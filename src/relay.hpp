#pragma once
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <unistd.h>

using Clock = std::chrono::steady_clock;
using Mask = uint32_t;

struct Fd {
    int n;
    explicit Fd(int fd=-1): n(fd) {}
    Fd(const Fd&)=delete;
    void reset(int fd=-1) {
        if (n>=0) close(n);
        n=fd;
    }
    ~Fd(){ reset(); }
};

inline Mask retry(SSL* tls,int result) {
    switch (SSL_get_error(tls,result)) {
    case SSL_ERROR_WANT_READ: return EPOLLIN;
    case SSL_ERROR_WANT_WRITE: return EPOLLOUT;
    default: return 0;
    }
}

// Storage belongs to the worker arena. Cursors are private to one stream.
// A failed SSL_write must be retried with identical bytes at the same address.
struct Buffer {
    char* data=nullptr;
    int begin=0, end=0;
    int size() const { return end-begin; }
    void consume(int n) { begin+=n; if(begin==end) begin=end=0; }
};

struct Relay {
    Buffer inbound, outbound;
    bool local_eof=false, remote_eof=false, sent_close=false;
    Mask read_wait=EPOLLIN, write_wait=EPOLLOUT;

    void reset(char* storage,int bytes) {
        inbound={storage};
        outbound={storage+bytes};
        local_eof=remote_eof=sent_close=false;
        read_wait=EPOLLIN;
        write_wait=EPOLLOUT;
    }

    bool flush_local(int fd, bool& progress) {
        int n;
        do {
            n=send(fd,inbound.data+inbound.begin,inbound.size(),MSG_NOSIGNAL);
        } while (n<0 && errno==EINTR);
        if (n<=0) return n<0 && errno==EAGAIN;
        inbound.consume(n);
        progress=true;
        return true;
    }

    // Level-triggered readiness is directional. Never probe the opposite
    // socket just because one side woke up. Try the corresponding write
    // immediately, subscribing to EPOLLOUT only for real backpressure.
    bool pump(SSL* tls,int fd,int bytes,Mask net_event,Mask app_event,
              Mask& remote,Mask& local,bool& progress) {
        if (net_event & (EPOLLHUP|EPOLLERR)) net_event |= EPOLLIN|EPOLLOUT;
        if (app_event & (EPOLLHUP|EPOLLERR)) app_event |= EPOLLIN|EPOLLOUT;
        if (inbound.size() && (app_event&EPOLLOUT) && !flush_local(fd,progress))
            return false;

        bool write_ready=net_event&write_wait;
        if (!outbound.size() && !local_eof && (app_event&EPOLLIN)) {
            int n=recv(fd,outbound.data,bytes,0);
            if (n>0) outbound.end=n;
            else if (!n) local_eof=true;
            else if (errno!=EAGAIN && errno!=EINTR) return false;
            write_ready=true;
        }
        if (write_ready && outbound.size()) {
            ERR_clear_error();
            int n=SSL_write(tls,outbound.data+outbound.begin,outbound.size());
            if (n>0) {
                outbound.consume(n);
                write_wait=EPOLLOUT;
                progress=true;
            } else if (!(write_wait=retry(tls,n))) return false;
        }
        if (write_ready && local_eof && !sent_close) {
            ERR_clear_error();
            int n=SSL_shutdown(tls);
            if (n>=0) sent_close=true;
            else if (!(write_wait=retry(tls,n))) return false;
        }
        // Drain plaintext left by a short read even if the underlying socket
        // is no longer readable. Stop after one record for fairness.
        bool can_read=net_event&read_wait;
        while (!remote_eof && !inbound.size() && (can_read || SSL_pending(tls)>0)) {
            ERR_clear_error();
            int n=SSL_read(tls,inbound.data,bytes);
            if (n>0) {
                read_wait=EPOLLIN;
                inbound.end=n;
                if (!flush_local(fd,progress)) return false;
                can_read=false;
            } else if (SSL_get_shutdown(tls)&SSL_RECEIVED_SHUTDOWN) {
                remote_eof=true;
                shutdown(fd,SHUT_WR);
            } else {
                read_wait=retry(tls,n);
                if (!read_wait) return false;
                break;
            }
        }
        remote=local=0;
        if (inbound.size()) local|=EPOLLOUT;
        else if (!remote_eof) remote|=read_wait;
        if (outbound.size() || (local_eof && !sent_close)) remote|=write_wait;
        else if (!local_eof) local|=EPOLLIN;
        return remote || local;
    }
};
