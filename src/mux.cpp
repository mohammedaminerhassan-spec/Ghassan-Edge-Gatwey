// Ghassan Mux — transport multiplexe sur un pool de connexions TLS mTLS.
// Même rôle que ghassan-edge (edge/agent, config similaire) mais un stream
// TCP tunnel n'ouvre plus une connexion TLS dédiée : des milliers de streams
// partagent quelques connexions persistantes (frames + fenetres de flux).
// Sémantique TCP transparente : FIN = half-close, RST = abandon, WINDOW = credit.
#include "config.hpp"
#include "net.hpp"
#include "runtime.hpp"
#include <arpa/inet.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <unistd.h>
#include <algorithm>
#include <atomic>
#include <chrono>
#include <csignal>
#include <cstring>
#include <iostream>
#include <memory>
#include <string>
#include <unordered_map>
#include <vector>

namespace {
using Clock = std::chrono::steady_clock;
// Per-stream flow-control window comes from config (window_kb); the 64 KiB
// default keeps worst-case buffering tiny even with many multiplexed streams.
constexpr uint32_t kFrameMax = 16384;
constexpr size_t kQueueMax = 4 * 1024 * 1024;
constexpr unsigned kBatch = 64;
constexpr uint8_t kOpen = 1, kData = 2, kFin = 3, kRst = 4, kPing = 5, kPong = 6, kWindowMsg = 7, kDatagram = 8;
volatile std::sig_atomic_t g_stop = 0;
volatile std::sig_atomic_t g_snapshot = 0;
std::atomic<unsigned long long> g_frames = 0, g_mux_bytes = 0, g_streams = 0;
void on_signal(int) { g_stop = 1; }
void on_snapshot(int) { g_snapshot = 1; }
uint64_t now_ms() { return std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now().time_since_epoch()).count(); }
void put32(char* p, uint32_t v) { p[0] = char(v >> 24); p[1] = char(v >> 16); p[2] = char(v >> 8); p[3] = char(v); }
uint32_t get32(const char* p) { return (uint32_t(uint8_t(p[0])) << 24) | (uint32_t(uint8_t(p[1])) << 16) | (uint32_t(uint8_t(p[2])) << 8) | uint32_t(uint8_t(p[3])); }

struct Node;
struct Stream {
    uint32_t id = 0;
    Node* tun = nullptr;
    Node* peer = nullptr;
    std::string pending;      // octets peer en attente de credit tunnel
    size_t pending_pos = 0;
    uint32_t send_window = 64 * 1024;
    uint32_t received_uncredited = 0;
    uint32_t credit = 0;       // octets verses au peer depuis le dernier WINDOW
    bool peer_eof = false;     // peer a ferme son sens ecriture (FIN envoye)
    bool tun_eof = false;      // FIN recu du tunnel
    bool peer_wr_shutdown = false;
    bool gated = false;
    bool dead = false;
    bool udp = false;                    // datagrammes (pas de flux TCP)
    sockaddr_in udp_dst{};               // edge: adresse client; agent: origine
    uint64_t last_activity = 0;
};

struct Node {
    enum Kind { listen_tun, listen_app, listen_udp, tunnel, peer } kind = peer;
    bool udp = false;                    // peer: socket SOCK_DGRAM
    int fd = -1;
    SSL* ssl = nullptr;
    int state = 0;             // tunnel: 0=tcp connect, 1=handshake, 2=actif, 3=attente retry (agent)
    uint32_t want = 0;         // masque epoll courant pour tunnel en handshake
    std::string in;            // tunnel: octets de frames non consommes
    std::string out;           // tunnel: file d'ecriture TLS
    size_t out_pos = 0;
    size_t write_retry_len = 0;
    uint32_t write_want = EPOLLOUT, read_want = EPOLLIN;
    uint64_t rtt_ms = 0;
    std::string peer_out;      // peer: octets vers le socket local
    size_t peer_out_pos = 0;
    Stream* stream = nullptr;  // peer uniquement
    bool connecting = false;
    bool closed = false;
    bool pooled_agent = false; // agent: le noeud survit a la deconnexion (retry)
    uint64_t last_rx = 0, last_ping = 0, next_retry = 0;
    int backoff_ms = 500;
    std::unordered_map<uint32_t, Stream*> streams; // tunnel uniquement
};
using Mask = uint32_t;

struct Engine {
    Config cfg;
    SSL_CTX* ctx = nullptr;
    int epfd = -1;
    std::vector<Node*> tunnels;       // edge: pool entrant; agent: slots permanents
    std::vector<Node*> graveyard;
    std::vector<Stream*> stream_grave;
    uint32_t next_id = 1;
    size_t tun_rr = 0;
    std::unordered_map<uint64_t, Stream*> udp_clients; // edge: (addr ip<<32|port) -> stream
    int udp_listen_fd = -1;
    std::vector<Node*> listeners;
    uint64_t rejected = 0, disconnects = 0, next_status = 0;
    void status();
    bool usable(Node* t) const {
        return !t->closed && t->state == 2 &&
               t->streams.size() < size_t(cfg.capacity);
    }

    bool edge() const { return cfg.edge; }
    uint32_t window_bytes() const { return uint32_t(cfg.window_kb) * 1024; }

    void watch(Node* n, Mask wanted) {
        if (n->fd < 0) return;
        epoll_event ev{};
        ev.data.ptr = n;
        ev.events = wanted;
        if (wanted == 0) epoll_ctl(epfd, EPOLL_CTL_DEL, n->fd, nullptr);
        else if (epoll_ctl(epfd, EPOLL_CTL_MOD, n->fd, &ev) < 0) epoll_ctl(epfd, EPOLL_CTL_ADD, n->fd, &ev);
    }
    void update_tunnel_events(Node* t) {
        if (t->closed || t->fd < 0) return;
        Mask m = 0;
        if (t->state == 0 || t->state == 1) m = t->want ? t->want : EPOLLOUT;
        else if (t->state == 2) m = t->read_want | (t->out_pos < t->out.size() ? t->write_want : 0u);
        watch(t, m);
    }
    void update_peer_events(Node* p) {
        if (p->closed || p->fd < 0) return;
        if (p->udp) { watch(p, EPOLLIN); return; }
        Mask m = 0;
        if (p->connecting) m = EPOLLOUT;
        else {
            bool peer_dead_read = p->stream && (p->stream->peer_eof || p->stream->gated);
            if (!peer_dead_read) m |= EPOLLIN;
            if (p->peer_out_pos < p->peer_out.size()) m |= EPOLLOUT;
        }
        watch(p, m);
    }

    static Mask ssl_retry(SSL* s, int n) {
        switch (SSL_get_error(s, n)) {
        case SSL_ERROR_WANT_READ: return EPOLLIN;
        case SSL_ERROR_WANT_WRITE: return EPOLLOUT;
        default: return 0;
        }
    }

    void sweep() {
        for (Node* n : graveyard) {
            if (n->ssl) SSL_free(n->ssl);
            delete n;
        }
        graveyard.clear();
        for (Stream* s : stream_grave) delete s;
        stream_grave.clear();
    }

    void send_frame(Node* tun, uint32_t id, uint8_t type, uint32_t aux, const char* pl, uint32_t len);
    void flush_tunnel(Node* t);
    void flush_peer(Node* p);
    void close_stream(Stream* st, bool rst);
    void maybe_finish(Stream* st);
    void close_tunnel(Node* t);
    void peer_readable(Node* p);
    void tunnel_readable(Node* t);
    void drive_handshake(Node* t);
    void drain_pending(Stream* st);
    Node* dial_agent_tunnel(Node* slot);
    void udp_edge_readable(Node* lst);
    void sweep_idle_udp(uint64_t now);
    void accept_all(Node* lst);
    void run();
};

void Engine::flush_tunnel(Node* t) {
    if (t->closed || t->state != 2) return;
    while (t->out_pos < t->out.size()) {
        ERR_clear_error();
        if (!t->write_retry_len) t->write_retry_len = std::min<size_t>(kFrameMax, t->out.size() - t->out_pos);
        int n = SSL_write(t->ssl, t->out.data() + t->out_pos, int(t->write_retry_len));
        if (n > 0) { t->out_pos += size_t(n); t->write_retry_len = 0; t->write_want = EPOLLOUT; continue; }
        Mask w = ssl_retry(t->ssl, n);
        if (!w) { close_tunnel(t); return; }
        t->write_want = w;
        break;
    }
    if (t->out_pos == t->out.size()) { t->out.clear(); t->out_pos = 0; }
    update_tunnel_events(t);
}

void Engine::send_frame(Node* tun, uint32_t id, uint8_t type, uint32_t aux, const char* pl, uint32_t len) {
    if (!tun || tun->closed || tun->state != 2) return;
    if (tun->out_pos) { tun->out.erase(0, tun->out_pos); tun->out_pos = 0; }
    if (tun->out.size() + 13 + len > kQueueMax) {
        ++rejected;
        close_tunnel(tun);
        return;
    }
    char h[13];
    put32(h, id); h[4] = char(type); put32(h + 5, len); put32(h + 9, aux);
    g_frames.fetch_add(1, std::memory_order_relaxed);
    if (len) g_mux_bytes.fetch_add(len, std::memory_order_relaxed);
    tun->out.append(h, 13);
    if (len) tun->out.append(pl, len);
    if (!tun->write_retry_len) flush_tunnel(tun);
}

void Engine::flush_peer(Node* p) {
    if (p->closed || p->connecting) return;
    while (p->peer_out_pos < p->peer_out.size()) {
        ssize_t n = send(p->fd, p->peer_out.data() + p->peer_out_pos, p->peer_out.size() - p->peer_out_pos, MSG_NOSIGNAL);
        if (n > 0) {
            p->peer_out_pos += size_t(n);
            Stream* st = p->stream;
            if (st && !st->dead) {
                st->credit += uint32_t(n);
                if (st->credit >= window_bytes() / 2 && st->tun && !st->tun->closed) {
                    uint32_t amt = st->credit; st->credit = 0;
                    st->received_uncredited -= amt;
                    send_frame(st->tun, st->id, kWindowMsg, amt, nullptr, 0);
                    if (st->dead) return;
                }
            }
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;
        close_stream(p->stream, true); return;
    }
    if (p->peer_out_pos == p->peer_out.size()) { p->peer_out.clear(); p->peer_out_pos = 0; }
    Stream* st = p->stream;
    if (st && !st->dead && st->tun_eof && !st->peer_wr_shutdown && p->peer_out.empty()) {
        shutdown(p->fd, SHUT_WR);
        st->peer_wr_shutdown = true;
        maybe_finish(st);
        return;
    }
    if (!p->closed) update_peer_events(p);
}

void Engine::maybe_finish(Stream* st) {
    if (!st || st->dead) return;
    if (st->peer_eof && st->tun_eof && st->peer_wr_shutdown) close_stream(st, false);
}

void Engine::close_stream(Stream* st, bool rst) {
    if (!st || st->dead) return;
    st->dead = true;
    Node* tun = st->tun;
    Node* peer = st->peer;
    
    if (tun) {
        auto it = tun->streams.find(st->id);
        if (it != tun->streams.end() && it->second == st) tun->streams.erase(it);
    }
    if (st->udp && edge()) {
        for (auto it = udp_clients.begin(); it != udp_clients.end();) {
            if (it->second == st) it = udp_clients.erase(it);
            else ++it;
        }
    }
    if (peer && !peer->closed) {
        peer->stream = nullptr;
        epoll_ctl(epfd, EPOLL_CTL_DEL, peer->fd, nullptr);
        close(peer->fd); peer->fd = -1; peer->closed = true;
        graveyard.push_back(peer);
    }
    stream_grave.push_back(st);
    if (rst && tun && !tun->closed) send_frame(tun, st->id, kRst, 0, nullptr, 0);
}

void Engine::close_tunnel(Node* t) {
    if (t->closed) return;
    ++disconnects;
    while (!t->streams.empty()) close_stream(t->streams.begin()->second, false);
    tunnels.erase(std::remove(tunnels.begin(), tunnels.end(), t), tunnels.end());
    if (t->fd >= 0) { epoll_ctl(epfd, EPOLL_CTL_DEL, t->fd, nullptr); close(t->fd); t->fd = -1; }
    if (t->ssl) { SSL_free(t->ssl); t->ssl = nullptr; }
    t->in.clear(); t->out.clear(); t->out_pos = 0; t->write_retry_len = 0;
    t->write_want = EPOLLOUT; t->read_want = EPOLLIN;
    if (t->pooled_agent) {
        t->closed = false;
        t->state = 3;
        t->next_retry = now_ms() + uint64_t(t->backoff_ms);
        t->backoff_ms = std::min(5000, t->backoff_ms * 2);
        tunnels.push_back(t); // reste un slot du pool agent
    } else {
        t->closed = true;
        graveyard.push_back(t);
    }
}

void Engine::drain_pending(Stream* st) {
    if (!st || st->dead || !st->tun || st->tun->closed) return;
    while (st->pending_pos < st->pending.size() && st->send_window > 0) {
        uint32_t n = uint32_t(st->pending.size() - st->pending_pos);
        if (n > kFrameMax) n = kFrameMax;
        if (n > st->send_window) n = st->send_window;
        send_frame(st->tun, st->id, kData, 0, st->pending.data() + st->pending_pos, n);
        if (st->dead || st->tun->closed) return;
        st->pending_pos += n;
        st->send_window -= n;
    }
    if (st->pending_pos == st->pending.size()) { st->pending.clear(); st->pending_pos = 0; }
    st->gated = st->pending_pos < st->pending.size();
    if (st->peer && !st->peer->closed) update_peer_events(st->peer);
}

void Engine::peer_readable(Node* p) {
    Stream* st = p->stream;
    if (!st || st->dead) return;
    if (p->udp) {
        char buf[65536];
        while (true) {
            sockaddr_in from{}; socklen_t fl = sizeof from;
            ssize_t n = recvfrom(p->fd, buf, sizeof buf, 0, reinterpret_cast<sockaddr*>(&from), &fl);
            if (n >= 0) {
                st->last_activity = now_ms();
                if (st->tun && !st->tun->closed)
                    send_frame(st->tun, st->id, kDatagram, 0, buf, uint32_t(n));
                if (st->dead || !st->tun || st->tun->closed) return;
                if (n < int(sizeof buf)) break;
                continue;
            }
            if (errno == EINTR) continue;
            break;
        }
        return;
    }
    char buf[65536];
    while (true) {
        ssize_t n = recv(p->fd, buf, sizeof buf, 0);
        if (n > 0) {
            size_t off = 0;
            while (off < size_t(n)) {
                if (st->send_window == 0) {
                    st->pending.append(buf + off, size_t(n) - off);
                    st->gated = true;
                    off = size_t(n);
                    break;
                }
                uint32_t chunk = uint32_t(size_t(n) - off);
                if (chunk > kFrameMax) chunk = kFrameMax;
                if (chunk > st->send_window) chunk = st->send_window;
                send_frame(st->tun, st->id, kData, 0, buf + off, chunk);
                if (st->dead || (st->tun && st->tun->closed)) return;
                off += chunk; st->send_window -= chunk;
            }
            if (st->gated) { update_peer_events(p); return; }
            if (size_t(n) < sizeof buf) break;
            continue;
        }
        if (n == 0) {
            st->peer_eof = true;
            if (st->tun && !st->tun->closed) send_frame(st->tun, st->id, kFin, 0, nullptr, 0);
            update_peer_events(p);
            maybe_finish(st);
            return;
        }
        if (errno == EINTR) continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) break;
        close_stream(st, true);
        return;
    }
}

void Engine::tunnel_readable(Node* t) {
    char buf[65536];
    while (true) {
        ssize_t n = 0;
        if (t->ssl) {
            ERR_clear_error();
            n = SSL_read(t->ssl, buf, int(sizeof buf));
            if (n <= 0) {
                if (SSL_get_shutdown(t->ssl) & SSL_RECEIVED_SHUTDOWN) { close_tunnel(t); return; }
                Mask w = ssl_retry(t->ssl, n);
                if (!w) { close_tunnel(t); return; }
                t->read_want = w; break;
            }
        } else { close_tunnel(t); return; }
        t->read_want = EPOLLIN;
        t->last_rx = now_ms();
        t->in.append(buf, size_t(n));
        if (t->in.size() > kQueueMax) { ++rejected; close_tunnel(t); return; }
        if (!SSL_pending(t->ssl)) break;
    }
    // parser les frames completes
    size_t pos = 0;
    update_tunnel_events(t);
    while (true) {
        if (t->closed || t->state != 2) return; // tunnel ferme pendant le dispatch: in a ete vide
        if (t->in.size() - pos < 13) break;
        const char* h = t->in.data() + pos;
        uint32_t id = get32(h);
        uint8_t type = uint8_t(h[4]);
        uint32_t len = get32(h + 5);
        uint32_t aux = get32(h + 9);
        const bool valid =
            ((type == kPing || type == kPong) && id == 0 && len == 0 && aux == 0) ||
            (id != 0 && (
                (type == kOpen && !edge() && len == 0 && aux <= 1) ||
                (type == kData && len > 0 && len <= kFrameMax && aux == 0) ||
                (type == kDatagram && len <= 65507 && aux == 0) ||
                ((type == kFin || type == kRst) && len == 0 && aux == 0) ||
                (type == kWindowMsg && len == 0 && aux > 0 && aux <= window_bytes())));
        if (!valid) { ++rejected; close_tunnel(t); return; }
        if (t->in.size() - pos < 13 + size_t(len)) break;
        const char* pl = t->in.data() + pos + 13;
        if (type == kPing) {
            send_frame(t, id, kPong, 0, nullptr, 0);
        } else if (type == kPong) {
            t->rtt_ms = now_ms() - t->last_ping;
        } else if (type == kOpen && !edge()) {
            if (t->streams.count(id)) { close_tunnel(t); return; }
            if (!usable(t) || (aux == 1 && !cfg.udp_port)) {
                ++rejected; send_frame(t, id, kRst, 0, nullptr, 0);
            } else {
                Stream* st = new Stream();
                st->id = id; st->tun = t; st->send_window = window_bytes(); st->last_activity = now_ms();
                t->streams[id] = st;
                g_streams.fetch_add(1, std::memory_order_relaxed);
                Node* peer = new Node();
                peer->kind = Node::peer; peer->stream = st; st->peer = peer;
                if (aux == 1) { // stream UDP: socket datagramme vers l'origine cfg.udp_port
                    st->udp = true; peer->udp = true;
                    st->last_activity = now_ms();
                    if (!resolve_ipv4(cfg.ingress_ip.c_str(), cfg.udp_port, st->udp_dst)) {
                        close_stream(st, true); pos += 13; continue;
                    }
                    peer->fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
                    if (peer->fd < 0 || connect(peer->fd, reinterpret_cast<sockaddr*>(&st->udp_dst), sizeof st->udp_dst) < 0) {
                        if (peer->fd >= 0) close(peer->fd);
                        st->dead = true;
                        t->streams.erase(id);
                        send_frame(t, id, kRst, 0, nullptr, 0);
                        delete peer; delete st;
                    } else {
                        epoll_event ev{}; ev.data.ptr = peer; ev.events = EPOLLIN;
                        epoll_ctl(epfd, EPOLL_CTL_ADD, peer->fd, &ev);
                    }
                    pos += 13 + size_t(len);
                    continue;
                }
                peer->fd = endpoint(cfg.ingress_ip.c_str(), cfg.local, false, cfg.nodelay);
                if (peer->fd < 0) {
                    st->dead = true;
                    t->streams.erase(id);
                    send_frame(t, id, kRst, 0, nullptr, 0);
                    delete peer; delete st;
                } else {
                    // endpoint() lance un connect() non-bloquant
                    peer->connecting = true;
                    epoll_event ev{}; ev.data.ptr = peer; ev.events = EPOLLOUT;
                    epoll_ctl(epfd, EPOLL_CTL_ADD, peer->fd, &ev);
                }
            }
        } else {
            auto it = t->streams.find(id);
            Stream* st = it == t->streams.end() ? nullptr : it->second;
            if (st && !st->dead) {
                if (type == kDatagram && st->udp) {
                    st->last_activity = now_ms();
                    int destfd = edge() ? udp_listen_fd : (st->peer ? st->peer->fd : -1);
                    if (destfd >= 0)
                        sendto(destfd, pl, len, MSG_NOSIGNAL,
                               reinterpret_cast<const sockaddr*>(&st->udp_dst), sizeof st->udp_dst);
                } else if (type == kData) {
                    if (st->peer && !st->peer->closed) {
                        if (st->udp || st->tun_eof || len > window_bytes() - st->received_uncredited) {
                            ++rejected; close_tunnel(t); return;
                        }
                        st->received_uncredited += len;
                        auto* p = st->peer;
                        if (p->peer_out_pos) { p->peer_out.erase(0, p->peer_out_pos); p->peer_out_pos = 0; }
                        p->peer_out.append(pl, len);
                        flush_peer(st->peer);
                        if (st->dead) { /* ferme pendant flush */ }
                    }
                } else if (type == kFin) {
                    st->tun_eof = true;
                    Node* peer = st->peer;
                    if (peer && !peer->connecting && !peer->closed) {
                        if (peer->peer_out_pos >= peer->peer_out.size() && !st->peer_wr_shutdown) {
                            shutdown(peer->fd, SHUT_WR);
                            st->peer_wr_shutdown = true;
                        } else flush_peer(peer);
                    }
                    maybe_finish(st);
                } else if (type == kRst) {
                    close_stream(st, false); // ne pas repondre RST a RST
                } else if (type == kWindowMsg) {
                    if (st->udp || aux > window_bytes() - st->send_window) { ++rejected; close_tunnel(t); return; }
                    st->send_window += aux;
                    drain_pending(st);
                }
            }
        }
        pos += 13 + size_t(len);
    }
    if (t->state == 2 && pos) t->in.erase(0, pos);
}

void Engine::drive_handshake(Node* t) {
    if (t->state == 0) {
        int err = 0; socklen_t el = sizeof err;
        if (getsockopt(t->fd, SOL_SOCKET, SO_ERROR, &err, &el) < 0 || err) { close_tunnel(t); return; }
        t->state = 1;
        t->want = EPOLLOUT | EPOLLIN;
    }
    if (t->state == 1) {
        ERR_clear_error();
        int n = SSL_do_handshake(t->ssl);
        if (n == 1) {
            t->state = 2;
            t->want = 0;
            t->backoff_ms = 500;
            t->last_rx = now_ms();
            t->last_ping = now_ms();
            sockaddr_in remote{}; socklen_t size = sizeof remote;
            char address[INET_ADDRSTRLEN]{};
            if (getpeername(t->fd, reinterpret_cast<sockaddr*>(&remote), &size) == 0)
                inet_ntop(AF_INET, &remote.sin_addr, address, sizeof address);
            std::cerr << "AUTHENTICATED " << (edge() ? "agent" : "edge")
                      << " peer=" << cfg.peer << " remote_ip=" << address
                      << " cipher=" << SSL_get_cipher(t->ssl) << '\n';
            update_tunnel_events(t);
            return;
        }
        Mask w = ssl_retry(t->ssl, n);
        if (!w) { close_tunnel(t); return; }
        t->want = w;
        update_tunnel_events(t);
    }
}

Node* Engine::dial_agent_tunnel(Node* slot) {
    Node* t = slot ? slot : new Node();
    t->kind = Node::tunnel;
    t->pooled_agent = true;
    t->closed = false;
    t->state = 0;
    t->want = EPOLLOUT;
    t->fd = endpoint_ex(cfg.ip.c_str(), cfg.fallback_ip.c_str(), cfg.expected_ip.c_str(), cfg.dns_server.c_str(), cfg.tunnel, false, cfg.nodelay);
    if (t->fd < 0) {
        if (slot) { t->state = 3; t->next_retry = now_ms() + uint64_t(t->backoff_ms); t->backoff_ms = std::min(5000, t->backoff_ms * 2); }
        else delete t;
        return nullptr;
    }
    t->ssl = SSL_new(ctx);
    if (!t->ssl || !SSL_set_fd(t->ssl, t->fd)) {
        close(t->fd); t->fd = -1;
        if (t->ssl) { SSL_free(t->ssl); t->ssl = nullptr; }
        if (slot) { t->state = 3; t->next_retry = now_ms() + uint64_t(t->backoff_ms); t->backoff_ms = std::min(5000, t->backoff_ms * 2); }
        else delete t;
        return nullptr;
    }
    SSL_set_hostflags(t->ssl, X509_CHECK_FLAG_NO_WILDCARDS | X509_CHECK_FLAG_NEVER_CHECK_SUBJECT);
    if (!SSL_set1_host(t->ssl, cfg.peer.c_str())) { close_tunnel(t); return nullptr; }
    SSL_set_connect_state(t->ssl);
    t->last_rx = now_ms(); t->last_ping = now_ms();
    epoll_event ev{}; ev.data.ptr = t; ev.events = EPOLLOUT;
    epoll_ctl(epfd, EPOLL_CTL_ADD, t->fd, &ev);
    if (!slot) tunnels.push_back(t);
    return t;
}

void Engine::accept_all(Node* lst) {
    for (unsigned batch=0; batch<kBatch; ++batch) {
        int fd = accept4(lst->fd, nullptr, nullptr, SOCK_CLOEXEC | SOCK_NONBLOCK);
        if (fd < 0) {
            if (errno == EINTR) continue;
            break;
        }
        int one = 1;
        if (cfg.nodelay) setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
        if (lst->kind == Node::listen_app) {
            Node* cand = nullptr;
            for (size_t tries = 0; tries < tunnels.size(); tries++) {
                Node* c = tunnels[tun_rr % tunnels.size()]; tun_rr++;
                if (usable(c)) { cand = c; break; }
            }
            if (!cand) { ++rejected; close(fd); continue; }
            Node* peer = new Node();
            peer->kind = Node::peer; peer->fd = fd;
            Stream* st = new Stream();
            st->id = (next_id += 2); if (st->id == 0) st->id = (next_id += 2);
            st->tun = cand; st->peer = peer; peer->stream = st; st->send_window = window_bytes();
            cand->streams[st->id] = st;
            g_streams.fetch_add(1, std::memory_order_relaxed);
            epoll_event ev{}; ev.data.ptr = peer; ev.events = EPOLLIN;
            epoll_ctl(epfd, EPOLL_CTL_ADD, fd, &ev);
            send_frame(cand, st->id, kOpen, 0, nullptr, 0);
            if (cand->closed) { /* close_tunnel a tue la stream */ }
        } else {
            size_t handshakes = 0;
            for (auto* t : tunnels) if (t->state != 2) ++handshakes;
            if (tunnels.size() >= size_t(cfg.capacity) || handshakes >= size_t(cfg.handshake_limit)) {
                ++rejected; close(fd); continue;
            }
            Node* t = new Node();
            t->kind = Node::tunnel; t->fd = fd; t->state = 1; t->want = EPOLLIN;
            t->ssl = SSL_new(ctx);
            if (!t->ssl || !SSL_set_fd(t->ssl, fd)) {
                if (t->ssl) SSL_free(t->ssl);
                close(fd); delete t; continue;
            }
            SSL_set_hostflags(t->ssl, X509_CHECK_FLAG_NO_WILDCARDS | X509_CHECK_FLAG_NEVER_CHECK_SUBJECT);
            if (!SSL_set1_host(t->ssl, cfg.peer.c_str())) { SSL_free(t->ssl); close(fd); delete t; continue; }
            SSL_set_accept_state(t->ssl);
            t->last_rx = now_ms(); t->last_ping = now_ms();
            tunnels.push_back(t); // suivi des timeouts meme pendant le handshake
            epoll_event ev{}; ev.data.ptr = t; ev.events = EPOLLIN;
            epoll_ctl(epfd, EPOLL_CTL_ADD, fd, &ev);
        }
    }
}

void Engine::udp_edge_readable(Node* lst) {
    char buf[65536];
    for (unsigned batch=0; batch<kBatch; ++batch) {
        sockaddr_in from{}; socklen_t fl = sizeof from;
        ssize_t n = recvfrom(lst->fd, buf, sizeof buf, 0, reinterpret_cast<sockaddr*>(&from), &fl);
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        uint64_t key = (uint64_t(ntohl(from.sin_addr.s_addr)) << 32) | uint64_t(ntohs(from.sin_port));
        Stream* st = nullptr;
        auto it = udp_clients.find(key);
        if (it != udp_clients.end()) st = it->second;
        if (!st || st->dead) {
            Node* cand = nullptr;
            for (size_t tries = 0; tries < tunnels.size(); tries++) {
                Node* c = tunnels[tun_rr % tunnels.size()]; tun_rr++;
                if (usable(c)) { cand = c; break; }
            }
            if (!cand) continue; // tunnel indisponible: datagramme perdu (UDP)
            Node* peer = new Node();
            peer->kind = Node::peer; peer->udp = true; peer->fd = -1; // dummy: envoi via udp_listen_fd
            st = new Stream();
            st->id = (next_id += 2); if (st->id == 0) st->id = (next_id += 2);
            st->tun = cand; st->peer = peer; peer->stream = st; st->send_window = window_bytes();
            st->udp = true; st->udp_dst = from; st->last_activity = now_ms();
            cand->streams[st->id] = st;
            udp_clients[key] = st;
            g_streams.fetch_add(1, std::memory_order_relaxed);
            send_frame(cand, st->id, kOpen, 1, nullptr, 0); // aux=1: stream UDP
            if (st->dead) continue;
        }
        st->last_activity = now_ms();
        if (st->tun && !st->tun->closed)
            send_frame(st->tun, st->id, kDatagram, 0, buf, uint32_t(n));
        if (st->dead) continue;
        if (n < int(sizeof buf)) break;
    }
}

void Engine::sweep_idle_udp(uint64_t now) {
    if (edge()) {
        std::vector<Stream*> stale;
        for (auto& kv : udp_clients)
            if (kv.second && !kv.second->dead && now - kv.second->last_activity > 120000) stale.push_back(kv.second);
        for (Stream* st : stale) close_stream(st, true);
    } else {
        std::vector<Stream*> stale;
        for (Node* t : tunnels)
            for (auto& kv : t->streams)
                if (kv.second && kv.second->udp && !kv.second->dead && now - kv.second->last_activity > 120000) stale.push_back(kv.second);
        for (Stream* st : stale) close_stream(st, true);
    }
}

void Engine::run() {
    epfd = epoll_create1(EPOLL_CLOEXEC);
    if (epfd < 0) throw std::runtime_error("epoll_create1");
    std::vector<epoll_event> evs(256);
    if (edge()) {
        int lt = endpoint_ex(cfg.ip.c_str(), cfg.fallback_ip.c_str(), cfg.expected_ip.c_str(), cfg.dns_server.c_str(), cfg.tunnel, true, cfg.nodelay, cfg.backlog);
        int la = endpoint(cfg.ingress_ip.c_str(), cfg.local, true, cfg.nodelay, cfg.backlog);
        if (lt < 0 || la < 0) throw std::runtime_error("listen failed");
        Node* a = new Node(); a->kind = Node::listen_tun; a->fd = lt;
        Node* b = new Node(); b->kind = Node::listen_app; b->fd = la;
        listeners = {a,b};
        epoll_event ev{};
        ev.data.ptr = a; ev.events = EPOLLIN; epoll_ctl(epfd, EPOLL_CTL_ADD, lt, &ev);
        ev.data.ptr = b; ev.events = EPOLLIN; epoll_ctl(epfd, EPOLL_CTL_ADD, la, &ev);
        if (cfg.udp_port > 0) {
            int lu = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
            sockaddr_in ua{};
            if (!resolve_ipv4(cfg.ingress_ip.c_str(), cfg.udp_port, ua))
                throw std::runtime_error("cannot resolve ingress_ip for UDP");
            if (lu < 0 || bind(lu, reinterpret_cast<sockaddr*>(&ua), sizeof ua) < 0)
                throw std::runtime_error("udp listen failed");
            udp_listen_fd = lu;
            Node* u = new Node(); u->kind = Node::listen_udp; u->fd = lu; listeners.push_back(u);
            ev.data.ptr = u; ev.events = EPOLLIN; epoll_ctl(epfd, EPOLL_CTL_ADD, lu, &ev);
        }
        std::cerr << "mux edge: tunnel=" << cfg.tunnel << " ingress=" << cfg.ingress_ip << ":" << cfg.local
                  << (cfg.udp_port ? " udp=" + cfg.ingress_ip + ":" + std::to_string(cfg.udp_port) : "") << "\n";
    } else {
        int pool = std::max(1, cfg.warm);
        for (int i = 0; i < pool; i++) {
            Node* slot = new Node();
            tunnels.push_back(slot);
            dial_agent_tunnel(slot);
        }
        std::cerr << "mux agent: pool=" << pool << " vers " << cfg.ip << ":" << cfg.tunnel << " origine=" << cfg.ingress_ip << ":" << cfg.local << "\n";
    }
    while (!g_stop) {
        int n = epoll_wait(epfd, evs.data(), int(evs.size()), 1000);
        if (n < 0) { if (errno == EINTR) continue; break; }
        for (int i = 0; i < n; i++) {
            Node* nd = static_cast<Node*>(evs[i].data.ptr);
            if (!nd || nd->closed) continue;
            Mask m = evs[i].events;
            if (nd->kind == Node::listen_udp) { udp_edge_readable(nd); continue; }
            if (nd->kind == Node::listen_tun || nd->kind == Node::listen_app) { accept_all(nd); continue; }
            if (nd->kind == Node::tunnel) {
                if (nd->state == 0 || nd->state == 1) { drive_handshake(nd); continue; }
                if (m & (EPOLLHUP | EPOLLERR) && !(m & EPOLLIN)) { close_tunnel(nd); continue; }
                if (m & nd->write_want) flush_tunnel(nd);
                if (!nd->closed && nd->state == 2 && ((m & nd->read_want) || SSL_pending(nd->ssl))) tunnel_readable(nd);
                continue;
            }
            // peer
            if (nd->connecting && (m & EPOLLOUT)) {
                int err = 0; socklen_t el = sizeof err;
                nd->connecting = false;
                if (getsockopt(nd->fd, SOL_SOCKET, SO_ERROR, &err, &el) < 0 || err) {
                    Stream* st = nd->stream;
                    if (st) close_stream(st, true);
                    continue;
                }
                Stream* st = nd->stream;
                if (st && st->tun_eof && nd->peer_out.empty() && !st->peer_wr_shutdown) {
                    shutdown(nd->fd, SHUT_WR); st->peer_wr_shutdown = true; maybe_finish(st);
                } else {
                    flush_peer(nd);
                }
                continue;
            }
            if (m & EPOLLOUT) flush_peer(nd);
            if (!nd->closed && !nd->stream) { /* stream fermee pendant flush */ }
            else if (!nd->closed && (m & (EPOLLIN | EPOLLRDHUP | EPOLLHUP))) peer_readable(nd);
        }
        sweep();
        uint64_t now = now_ms();
        // keepalive + retry agent
        std::vector<Node*> copy = tunnels;
        for (Node* t : copy) {
            if (t->closed) continue;
            if (!edge() && t->state == 3 && t->fd < 0 && now >= t->next_retry) dial_agent_tunnel(t);
            if (t->state == 2) {
                std::vector<Stream*> stalled;
                for (auto& [id, st] : t->streams) {
                    (void)id;
                    if (st->peer && st->peer->connecting && now >= st->last_activity && now - st->last_activity > 10000)
                        stalled.push_back(st);
                }
                for (auto* st : stalled) close_stream(st, true);
                if (t->state != 2) continue;
                if (now >= t->last_ping && now - t->last_ping >= 15000) {
                    t->last_ping = now;
                    send_frame(t, 0, kPing, 0, nullptr, 0);
                }
                if (!t->closed && now >= t->last_rx && now - t->last_rx > 45000) close_tunnel(t);
            } else if ((t->state == 0 || t->state == 1) && now >= t->last_rx && now - t->last_rx > 45000) {
                close_tunnel(t); // handshake/connect gele: ne pas garder le slot
            }
        }
        sweep_idle_udp(now);
        if (g_snapshot || (cfg.status_seconds && now >= next_status)) {
            g_snapshot = 0;
            status();
            next_status = now + uint64_t(cfg.status_seconds) * 1000;
        }
        sweep();
    }
    for (Node* t : std::vector<Node*>(tunnels)) {
        t->pooled_agent = false;
        close_tunnel(t);
    }
    for (Node* n : listeners) { close(n->fd); delete n; }
    sweep();
    close(epfd);
}

void Engine::status() {
    size_t active = 0, streams = 0;
    uint64_t latency = 0;
    for (auto* t : tunnels) {
        if (t->state == 2) { ++active; latency = std::max(latency, t->rtt_ms); }
        streams += t->streams.size();
    }
    const bool color = isatty(STDERR_FILENO);
    std::cerr << (color ? (active ? "\033[32m" : "\033[33m") : "")
              << (active ? "ONLINE" : "WAITING") << (color ? "\033[0m" : "")
              << " role=" << (edge() ? "edge" : "agent")
              << " domain=" << (cfg.public_domain.empty() ? "(unset)" : cfg.public_domain)
              << " endpoint=" << cfg.ip << ":" << cfg.tunnel
              << " dns=" << (cfg.dns_server.empty() ? "system" : cfg.dns_server)
              << " service=" << cfg.ingress_ip << ":" << cfg.local
              << " tls=1.3-mTLS connected=" << active
              << " active_streams=" << streams << " total_streams=" << g_streams.load()
              << " sent_frames=" << g_frames.load() << " sent_payload_bytes=" << g_mux_bytes.load()
              << " rejected=" << rejected << " disconnects=" << disconnects
              << " max_ping_rtt_ms=" << latency << '\n';
}

using Context = std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)>;
Context make_ctx(const Config& c) {
    Context ctx(SSL_CTX_new(TLS_method()), SSL_CTX_free);
    if (!ctx || !SSL_CTX_set_min_proto_version(ctx.get(), TLS1_3_VERSION) ||
        !SSL_CTX_load_verify_locations(ctx.get(), c.ca.c_str(), nullptr) ||
        !SSL_CTX_use_certificate_chain_file(ctx.get(), c.cert.c_str()) ||
        !SSL_CTX_use_PrivateKey_file(ctx.get(), c.key.c_str(), SSL_FILETYPE_PEM) ||
        !SSL_CTX_check_private_key(ctx.get()))
        throw std::runtime_error("mux: TLS credentials unavailable");
    SSL_CTX_set_verify(ctx.get(), SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, nullptr);
    SSL_CTX_set_mode(ctx.get(), SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
    if (c.release_buffers) SSL_CTX_set_mode(ctx.get(), SSL_MODE_RELEASE_BUFFERS);
    SSL_CTX_set_num_tickets(ctx.get(), c.tickets ? 2 : 0);
    return ctx;
}
} // namespace

int main(int argc, char** argv) try {
    if (argc == 2 && std::string_view(argv[1]) == "--version") { std::cout << "Ghassan Tunnel 0.4.0 (Linux)\n"; return 0; }
    const bool check = argc == 3 && std::string_view(argv[1]) == "--check";
    if (!check && argc != 2) throw std::runtime_error("usage: ghassan-mux [--check] CONFIG.yaml | --version");
    std::signal(SIGPIPE, SIG_IGN);
    std::signal(SIGINT, on_signal);
    std::signal(SIGTERM, on_signal);
    std::signal(SIGUSR1, on_snapshot);
    Engine e;
    e.cfg = load(argv[argc-1]);
    if (e.cfg.workers != 1) throw std::runtime_error("mux currently supports one worker");
    check_limits(e.cfg);
    Context ctx = make_ctx(e.cfg);
    e.ctx = ctx.get();
    if (check) { e.status(); std::cout << "Configuration and TLS credentials valid\n"; return 0; }
    if (!e.cfg.edge) {
        std::vector<sockaddr_in> addresses;
        resolve_candidates(e.cfg.ip.c_str(), e.cfg.tunnel, e.cfg.dns_server.c_str(), addresses);
        if (addresses.empty()) std::cerr << "DNS " << e.cfg.ip << " -> no IPv4 response\n";
        for (const auto& address : addresses) {
            char ip[INET_ADDRSTRLEN]{};
            if (inet_ntop(AF_INET, &address.sin_addr, ip, sizeof ip))
                std::cerr << "DNS " << e.cfg.ip << " -> " << ip << '\n';
        }
    }
    if (!e.cfg.public_domain.empty()) {
        std::vector<sockaddr_in> public_addresses;
        resolve_candidates(e.cfg.public_domain.c_str(), 443, "", public_addresses);
        if (public_addresses.empty()) std::cerr << "PUBLIC DNS " << e.cfg.public_domain << " -> unresolved\n";
        for (const auto& a : public_addresses) {
            char ip[INET_ADDRSTRLEN]{};
            if (inet_ntop(AF_INET, &a.sin_addr, ip, sizeof ip))
                std::cerr << "PUBLIC DNS " << e.cfg.public_domain << " -> " << ip << '\n';
        }
    }
    e.run();
    return 0;
} catch (const std::exception& ex) {
    std::cerr << ex.what() << '\n';
    return 1;
}
