#pragma once
#include "relay.hpp"
#include <algorithm>
#include "config.hpp"
#include <memory>
#include <vector>
#include <openssl/x509v3.h>

using namespace std::chrono_literals;
using Session=std::unique_ptr<SSL,decltype(&SSL_free)>;

inline int endpoint(const char* ip,int port,bool server) {
    int fd=socket(AF_INET,SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK,0);
    if (fd<0) return -1;
    sockaddr_in addr{};
    addr.sin_family=AF_INET;
    addr.sin_port=htons(port);
    inet_pton(AF_INET,ip,&addr.sin_addr);
    auto* sa=reinterpret_cast<sockaddr*>(&addr);
    if (server) {
        int yes=1;
        setsockopt(fd,SOL_SOCKET,SO_REUSEADDR,&yes,sizeof yes);
        if (bind(fd,sa,sizeof addr)==0 && listen(fd,128)==0) return fd;
    } else {
        if (connect(fd,sa,sizeof addr)==0) return fd;
        if (errno==EINPROGRESS) return fd;
    }
    close(fd);
    return -1;
}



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
        Slot() {} // Leave payload storage untouched until the first transfer.
    };
    const Config& config;
    SSL_CTX* ctx;
    Fd queue{epoll_create1(EPOLL_CLOEXEC)};
    int listener, ingress;
    std::vector<Slot> slots;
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
        if (!config.edge && (s.phase==Phase::dialing || s.phase==Phase::handshake)) {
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

    bool advance(Slot& s) {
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
                s.local.reset(endpoint("127.0.0.1",config.local,false));
                if (s.local.n<0) return false;
                s.phase=Phase::origin;
                s.deadline=Clock::now()+3s;
                return watch(s.remote.n,s.remote_mask,0,s.tag) &&
                       watch(s.local.n,s.local_mask,EPOLLOUT,s.tag|1);
            }
            s.phase=Phase::active;
            s.deadline=Clock::now()+std::chrono::seconds(config.idle);
        } else if (s.phase==Phase::origin) {
            if (!connected(s.local.n)) return false;
            s.phase=Phase::active;
            backoff=100;
            s.deadline=Clock::now()+std::chrono::seconds(config.idle);
        }
        if (s.phase==Phase::active &&
            !s.relay.pump(tls,s.local.n,remote,local,s.deadline,config.idle)) return false;
        return watch(s.remote.n,s.remote_mask,remote,s.tag) &&
               watch(s.local.n,s.local_mask,local,s.tag|1);
    }

    void start(Slot& s,int fd) {
        s.remote.reset(fd);
        s.relay.reset();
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
        else SSL_set_connect_state(tls);
        if (!watch(fd,s.remote_mask,config.edge?EPOLLIN:EPOLLOUT,s.tag)) release(s);
    }

    Slot* find(Phase p) {
        for (auto& s:slots) if (s.phase==p) return &s;
        return nullptr;
    }

    void accept_one(bool tunnel) {
        auto* s=find(tunnel?Phase::free:Phase::ready);
        if (!s) return;
        int fd=accept4(tunnel?listener:ingress,nullptr,nullptr,SOCK_CLOEXEC|SOCK_NONBLOCK);
        if (fd<0) {
            changed=true;
            if (errno!=EAGAIN && errno!=EINTR) resume_accept=Clock::now()+250ms;
            return;
        }
        changed=true;
        if (tunnel) return start(*s,fd);
        s->local.reset(fd);
        s->phase=Phase::marker;
        s->deadline=Clock::now()+3s;
        if (!advance(*s)) release(*s);
    }

    void maintain() {
        auto now=Clock::now();
        // Skip slot scans on steady-state traffic until the next timer tick.
        if (!changed && now<next_scan) return;
        changed=false;
        next_scan=now+250ms;
        int spare=0;
        for (auto& s:slots) {
            if (s.phase!=Phase::free && now>=s.deadline) release(s);
            if (s.phase==Phase::dialing || s.phase==Phase::handshake || s.phase==Phase::marker)
                ++spare;
        }
        if (config.edge) {
            bool enabled=now>=resume_accept;
            if (!watch(listener,listening,enabled && find(Phase::free)?EPOLLIN:0u,tunnel_key) ||
                !watch(ingress,accepting,enabled && find(Phase::ready)?EPOLLIN:0u,ingress_key))
                throw std::runtime_error("cannot register listener");
        } else {
            while (spare<2 && Clock::now()>=next_dial) {
                auto* s=find(Phase::free);
                if (!s) break;
                start(*s,endpoint(config.ip.c_str(),config.tunnel,false));
                ++spare;
            }
        }
    }

public:
    Reactor(const Config& c,SSL_CTX* context,int in,int app)
        :config(c),ctx(context),listener(in),ingress(app),slots(c.capacity) {
        if (queue.n<0) throw std::runtime_error("cannot create epoll queue");
    }

    void run() {
        std::array<epoll_event,64> events{};
        for (;;) {
            maintain();
            auto wait=std::chrono::ceil<std::chrono::milliseconds>(next_scan-Clock::now());
            int n=epoll_wait(queue.n,events.data(),events.size(),std::max(0,int(wait.count())));
            if (n<0 && errno!=EINTR) throw std::runtime_error("epoll_wait failed");
            for (int i=0;i<n;++i) {
                uint64_t key=events[i].data.u64;
                if (key==tunnel_key || key==ingress_key) {
                    accept_one(key==tunnel_key);
                    continue;
                }
                auto& s=slots[(key&0xffff)>>1];
                if (s.phase==Phase::free || (key&~uint64_t{1})!=s.tag) continue;
                if (!(key&1) && s.phase==Phase::origin) continue;
                if (s.phase==Phase::ready || !advance(s)) release(s);
            }
        }
    }
};
