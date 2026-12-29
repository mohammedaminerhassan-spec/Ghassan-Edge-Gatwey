#pragma once
#include <array>
#include <chrono>
#include <cerrno>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <unistd.h>
#include <openssl/ssl.h>
#include <openssl/err.h>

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

struct Buffer {
    std::array<char,16384> data;
    int begin=0, end=0;
    int size() const { return end-begin; }
    void consume(int n) { begin+=n; if(begin==end) begin=end=0; }
};

inline Mask retry(SSL* tls,int result) {
    switch (SSL_get_error(tls,result)) {
    case SSL_ERROR_WANT_READ: return EPOLLIN;
    case SSL_ERROR_WANT_WRITE: return EPOLLOUT;
    default: return 0;
    }
}

// Fixed storage belongs to the worker. Reset cursors only, never transmit
// bytes beyond end. A stalled receiver bounds the sender to one buffer.
struct Relay {
    Buffer inbound, outbound;
    bool local_eof=false, remote_eof=false, sent_close=false;
    Mask read_wait=EPOLLIN, write_wait=EPOLLOUT;

    void reset() {
        inbound.begin=inbound.end=outbound.begin=outbound.end=0;
        local_eof=remote_eof=sent_close=false;
        read_wait=EPOLLIN;
        write_wait=EPOLLOUT;
    }

    bool pump(SSL* tls,int fd,Mask& remote,Mask& local,Clock::time_point& deadline,int idle) {
        bool progress=false;
        // One record per turn, including a speculative nonblocking read
        // to drain bytes OpenSSL may already hold after reading the marker.
        if (inbound.size()) {
            int n=send(fd,inbound.data.data()+inbound.begin,inbound.size(),MSG_NOSIGNAL);
            if (n>0) { inbound.consume(n); progress=true; }
            else if (errno!=EAGAIN && errno!=EINTR) return false;
        }
        if (!outbound.size() && !local_eof) {
            int n=recv(fd,outbound.data.data(),outbound.data.size(),0);
            if (n>0) outbound.end=n;
            else if (n==0) local_eof=true;
            else if (errno!=EAGAIN && errno!=EINTR) return false;
        }
        if (outbound.size()) {
            ERR_clear_error();
            int n=SSL_write(tls,outbound.data.data()+outbound.begin,outbound.size());
            if (n>0) {
                outbound.consume(n);
                progress=true;
            } else if (!(write_wait=retry(tls,n))) return false;
        }
        if (local_eof && !sent_close) {
            ERR_clear_error();
            int n=SSL_shutdown(tls);
            if (n>=0) sent_close=true;
            else if (!(write_wait=retry(tls,n))) return false;
        }
        if (!remote_eof && !inbound.size()) {
            ERR_clear_error();
            int n=SSL_read(tls,inbound.data.data(),inbound.data.size());
            if (n>0) inbound.end=n;
            else if (SSL_get_shutdown(tls)&SSL_RECEIVED_SHUTDOWN) {
                remote_eof=true;
                shutdown(fd,SHUT_WR);
            } else if (!(read_wait=retry(tls,n))) return false;
        }
        if (progress) deadline=Clock::now()+std::chrono::seconds(idle);
        remote=local=0;
        if (inbound.size()) local|=EPOLLOUT;
        else if (!remote_eof) remote|=read_wait;
        if (outbound.size() || (local_eof && !sent_close)) remote|=write_wait;
        else if (!local_eof) local|=EPOLLIN;
        return remote || local;
    }
};
