#pragma once
#include "relay.hpp"
#include "net.hpp"
#include "slots.hpp"
#include "runtime.hpp"
#include <array>
#include <algorithm>
#include "config.hpp"
#include <memory>
#include <vector>
#include <openssl/x509v3.h>

using namespace std::chrono_literals;
using Session=std::unique_ptr<SSL,decltype(&SSL_free)>;

// Each worker owns its slots and epoll instance. Only listening sockets and
// the immutable TLS context are shared. A generation tag rejects stale events
// after closing a socket and recycling its slot in the same epoll batch.
class Reactor {
    enum class Phase { free, dialing, handshake, ready, marker, origin, active };
    struct Slot {
        Fd remote, local;
        Session session{nullptr,SSL_free};
        Phase phase=Phase::free;
        uint64_t tag=0;
        Mask remote_mask=0, local_mask=0;
        Clock::time_point deadline;
        char marker='G';
        Relay relay;
    };
    const Config& config;
    Control& control;
    const int worker;
    SlotSet available, ready;
    int spare=0, handshakes=0;
    bool draining=false;
    unsigned snapshot=0;
    uint64_t streams=0, rejected=0, expired=0, wakeups=0;
    Clock::time_point drain_until{};
    SSL_CTX* ctx;
    Fd queue{epoll_create1(EPOLL_CLOEXEC)};
    int listener, ingress;
    std::vector<Slot> slots;
    std::unique_ptr<char[]> storage;
    Clock::time_point batch_time{};
    Mask listening=0, accepting=0;
    uint64_t generation=0;
    Clock::time_point next_dial{}, resume_accept{};
    int backoff=100;
    bool changed=true;
    Clock::time_point next_scan{};
    static constexpr uint64_t tunnel_key=1, ingress_key=2;

    bool watch(int fd,Mask& current,Mask wanted,uint64_t key) {
        if (current==wanted) return true;
        epoll_event ev{};
        ev.data.u64=key;
        ev.events=wanted;
        int op=!wanted ? EPOLL_CTL_DEL : current ? EPOLL_CTL_MOD : EPOLL_CTL_ADD;
        if (epoll_ctl(queue.n,op,fd,&ev)<0) return false;
        current=wanted;
        return true;
    }

    void release(Slot& s) {
        unsigned index=&s-slots.data();
        if (s.phase==Phase::ready) ready.remove(index);
        available.add(index);
        if (s.phase==Phase::handshake) {
            ++rejected;
            if (config.edge) --handshakes;
        }
        if (!config.edge && (s.phase==Phase::dialing || s.phase==Phase::handshake ||
                             s.phase==Phase::marker)) {
            --spare;
            next_dial=Clock::now()+std::chrono::milliseconds(backoff);
            backoff=std::min(5000,backoff*2);
        }
        changed=true;
        s.session.reset();
        s.remote.reset();
        s.local.reset();
        s.remote_mask=s.local_mask=0;
        s.phase=Phase::free;
    }

    static bool connected(int fd) {
        int error=0;
        socklen_t len=sizeof error;
        return getsockopt(fd,SOL_SOCKET,SO_ERROR,&error,&len)==0 && !error;
    }

    bool advance(Slot& s,Mask net_event=0,Mask app_event=0) {
        SSL* tls=s.session.get();
        Mask remote=0, local=0;
        if (s.phase==Phase::dialing) {
            if (!connected(s.remote.n)) return false;
            s.phase=Phase::handshake;
            s.deadline=Clock::now()+5s;
        }
        if (s.phase==Phase::handshake) {
            ERR_clear_error();
            int n=SSL_do_handshake(tls);
            if (n!=1) {
                remote=retry(tls,n);
                return remote && watch(s.remote.n,s.remote_mask,remote,s.tag);
            }
            changed=true;
            s.phase=config.edge ? Phase::ready : Phase::marker;
            if (config.edge) {
                --handshakes;
                ready.add(&s-slots.data());
            }
            s.deadline=Clock::now()+3600s;
        }
        if (s.phase==Phase::ready) remote=EPOLLIN;
        if (s.phase==Phase::marker) {
            ERR_clear_error();
            int n=config.edge ? SSL_write(tls,&s.marker,1) : SSL_read(tls,&s.marker,1);
            if (n!=1) {
                remote=retry(tls,n);
                return remote && watch(s.remote.n,s.remote_mask,remote,s.tag);
            }
            changed=true;
            if (s.marker!='G') return false;
            if (!config.edge) {
                // The marker read has processed any NewSessionTicket the
                // edge flushed with it; only keep a truly resumable session.
                if (config.tickets) {
                    if (SSL_SESSION* fresh=SSL_get1_session(tls)) {
                        if (SSL_SESSION_get_ticket_lifetime_hint(fresh)>0)
                            control.client_session.put(fresh); // transfers our reference
                        else SSL_SESSION_free(fresh);
                    }
                }
                --spare;
                s.phase=Phase::origin;
                s.local.reset(endpoint(config.ingress_ip.c_str(),config.local,false,config.nodelay));
                if (s.local.n<0) return false;
                s.deadline=Clock::now()+3s;
                return watch(s.remote.n,s.remote_mask,0,s.tag) &&
                       watch(s.local.n,s.local_mask,EPOLLOUT,s.tag|1);
            }
            ++streams;
            s.phase=Phase::active;
            s.deadline=Clock::now()+std::chrono::seconds(config.idle);
        } else if (s.phase==Phase::origin) {
            if (!connected(s.local.n)) return false;
            ++streams;
            s.phase=Phase::active;
            // SSL_read of the marker may have buffered the first data record.
            net_event=EPOLLIN;
            backoff=100;
            s.deadline=Clock::now()+std::chrono::seconds(config.idle);
        }
        if (s.phase==Phase::active) {
            bool progress=false;
            if (!s.relay.pump(tls,s.local.n,config.buffer_bytes,net_event,app_event,
                              remote,local,progress)) return false;
            if (progress) s.deadline=batch_time+std::chrono::seconds(config.idle);
        }
        return watch(s.remote.n,s.remote_mask,remote,s.tag) &&
               watch(s.local.n,s.local_mask,local,s.tag|1);
    }

    void start(Slot& s,int fd) {
        available.remove(&s-slots.data());
        if (config.edge) ++handshakes;
        else ++spare;
        s.remote.reset(fd);
        s.relay.reset(storage.get()+(&s-slots.data())*2*config.buffer_bytes,config.buffer_bytes);
        s.marker='G';
        s.phase=config.edge ? Phase::handshake : Phase::dialing;
        s.deadline=Clock::now()+5s;
        s.tag=(++generation<<16) | (uint64_t(&s-slots.data())<<1);
        s.session.reset(SSL_new(ctx));
        SSL* tls=s.session.get();
        if (fd<0 || !tls || !SSL_set_fd(tls,fd)) return release(s);
        SSL_set_hostflags(tls,X509_CHECK_FLAG_NO_WILDCARDS|X509_CHECK_FLAG_NEVER_CHECK_SUBJECT);
        if (!SSL_set1_host(tls,config.peer.c_str())) return release(s);
        if (config.edge) SSL_set_accept_state(tls);
        else {
            SSL_set_connect_state(tls);
            if (config.tickets) {
                if (SSL_SESSION* offered=control.client_session.take()) {
                    SSL_set_session(tls,offered);
                    SSL_SESSION_free(offered); // set_session took its own reference
                }
            }
        }
        if (!watch(fd,s.remote_mask,config.edge?EPOLLIN:EPOLLOUT,s.tag)) release(s);
    }

    void accept_batch(bool tunnel) {
        SlotSet& candidates=tunnel ? available : ready;
        for (int count=0;count<8 && !candidates.empty();++count) {
            // Stop accepting before allocating an SSL object when the
            // unauthenticated budget is full. Existing streams keep flowing.
            if (tunnel && handshakes>=config.handshake_limit) return;
            int index=candidates.first();
            auto& s=slots[index];
            int fd=accept4(tunnel?listener:ingress,nullptr,nullptr,SOCK_CLOEXEC|SOCK_NONBLOCK);
            if (fd<0) {
                if (errno!=EAGAIN && errno!=EINTR) {
                    resume_accept=Clock::now()+250ms;
                    changed=true;
                }
                return;
            }
            changed=true;
            if (tunnel) {
                start(s,fd);
                continue;
            }
            ready.remove(index);
            s.local.reset(fd);
            s.phase=Phase::marker;
            s.deadline=Clock::now()+3s;
            if (!advance(s)) release(s);
        }
    }

    bool maintain() {
        auto now=Clock::now();
        if (!draining && control.stop.load(std::memory_order_relaxed)) {
            draining=true;
            drain_until=now+std::chrono::seconds(config.drain_seconds);
            next_scan=now;
            changed=true;
        }
        auto requested=control.snapshot.load(std::memory_order_relaxed);
        if (requested!=snapshot) {
            snapshot=requested;
            int active=0;
            for (const auto& s:slots) active+=s.phase==Phase::active;
            std::osyncstream(std::cerr)<<"worker="<<worker<<" active="<<active
                <<" pending_tls="<<handshakes<<" established="<<streams<<" handshake_failures="<<rejected
                <<" timeouts="<<expired<<" wakeups="<<wakeups<<'\n';
        }
        // A connection churn burst must not turn into O(capacity) work
        // per accept. Scan deadlines only on the maintenance tick.
        if (now>=next_scan) {
            next_scan=now+250ms;
            for (auto& s:slots) {
                if (s.phase==Phase::free) continue;
                if (draining && s.phase!=Phase::active) release(s);
                else if (now>=s.deadline) { ++expired; release(s); }
            }
            changed=true;
        }
        if (!changed) return true;
        changed=false;
        if (draining) {
            if (now>=drain_until) return false;
            if (std::none_of(slots.begin(),slots.end(),[](const Slot& s) {
                return s.phase==Phase::active;
            })) return false;
        }
        if (config.edge) {
            bool enabled=!draining && now>=resume_accept;
            bool admit=enabled && !available.empty() && handshakes<config.handshake_limit;
            if (!watch(listener,listening,admit?EPOLLIN:0u,tunnel_key) ||
                !watch(ingress,accepting,enabled && !ready.empty()?EPOLLIN:0u,ingress_key))
                throw std::runtime_error("cannot register listener");
        } else if (!draining) {
            for (int i=0;i<8 && spare<config.warm && !available.empty() && now>=next_dial;i++)
                start(slots[available.first()],endpoint_ex(config.ip.c_str(),config.fallback_ip.c_str(),config.expected_ip.c_str(),config.dns_server.c_str(),config.tunnel,false,config.nodelay));
        }
        return true;
    }

public:
    Reactor(const Config& c,SSL_CTX* context,int in,int app,Control& signals,int id)
        :config(c),control(signals),worker(id),ctx(context),listener(in),ingress(app),slots(c.capacity),
         storage(std::make_unique_for_overwrite<char[]>(c.pool_bytes())) {
        for (int i=0;i<c.capacity;++i) available.add(i);
        if (queue.n<0) throw std::runtime_error("cannot create epoll queue");
    }

    void run() {
        std::array<epoll_event,256> events{};
        while (maintain()) {
            auto wait=std::chrono::ceil<std::chrono::milliseconds>(next_scan-Clock::now());
            int n=epoll_wait(queue.n,events.data(),events.size(),std::max(0,int(wait.count())));
            if (n<0 && errno!=EINTR) throw std::runtime_error("epoll_wait failed");
            if (!n) continue;
            ++wakeups;
            batch_time=Clock::now();
            for (int i=0;i<n;++i) {
                uint64_t key=events[i].data.u64;
                if (key==tunnel_key || key==ingress_key) {
                    if (!draining) accept_batch(key==tunnel_key);
                    continue;
                }
                auto& s=slots[(key&0xffff)>>1];
                if (s.phase==Phase::free || (key&~uint64_t{1})!=s.tag) continue;
                if (!(key&1) && s.phase==Phase::origin) continue;
                Mask mask=events[i].events;
                if (s.phase==Phase::ready || !advance(s,(key&1)?0:mask,(key&1)?mask:0))
                    release(s);
            }
        }
    }
};
