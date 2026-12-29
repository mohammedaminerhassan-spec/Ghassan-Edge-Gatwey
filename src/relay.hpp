#pragma once
#include <array>
#include <chrono>
#include <poll.h>
#include <unistd.h>
#include <openssl/ssl.h>
#include <sys/socket.h>

struct Fd {
    int n;
    explicit Fd(int fd): n(fd) {}
    Fd(const Fd&)=delete;
    ~Fd(){ if(n>=0) close(n); }
};

struct Buffer {
    std::array<char,16384> data;
    int begin=0, end=0;
    int size() const { return end-begin; }
    void consume(int n) { begin+=n; if(begin==end) begin=end=0; }
};

// One owner per SSL object. Stop reading a direction while its buffer is full.
inline void relay(SSL* tls,int local,int idle) {
    Buffer to_tls, to_local;
    using Clock=std::chrono::steady_clock;
    auto last=Clock::now();
    short read_event=POLLIN, write_event=POLLOUT;
    bool eof=false;
    while (Clock::now()-last < std::chrono::seconds(idle)) {
        pollfd fds[2]{{SSL_get_fd(tls),0,0},{local,0,0}};
        if (!to_local.size() && !eof) fds[0].events |= read_event;
        if (to_tls.size() && !eof) fds[0].events |= write_event;
        if (!to_tls.size() && !eof) fds[1].events |= POLLIN;
        if (to_local.size()) fds[1].events |= POLLOUT;
        if (eof && !to_local.size()) break;
        if (!fds[0].events) fds[0].fd=-1;
        if (!fds[1].events) fds[1].fd=-1;
        bool pending=!eof && !to_local.size() && SSL_pending(tls)>0;
        if (poll(fds,2,pending?0:1000)<0) return;
        auto ready=fds[0].revents;
        auto plain=fds[1].revents;
        if ((ready|plain)&(POLLERR|POLLNVAL)) return;
        if (to_local.size() && (plain&POLLOUT)) {
            int n=send(local,to_local.data.data()+to_local.begin,to_local.size(),MSG_NOSIGNAL);
            if (n>0) { to_local.consume(n); last=Clock::now(); }
            else if (errno!=EAGAIN) return;
        }
        if (eof) continue;
        if (!to_tls.size() && (plain&(POLLIN|POLLHUP))) {
            int n=recv(local,to_tls.data.data(),to_tls.data.size(),0);
            if (n==0) break;
            if (n>0) to_tls.end=n;
            else if (errno!=EAGAIN) return;
        }
        if (to_tls.size() && (ready&write_event)) {
            int n=SSL_write(tls,to_tls.data.data()+to_tls.begin,to_tls.size());
            if (n>0) { to_tls.consume(n); write_event=POLLOUT; last=Clock::now(); }
            else {
                int err=SSL_get_error(tls,n);
                if (err==SSL_ERROR_WANT_READ) write_event=POLLIN;
                else if (err==SSL_ERROR_WANT_WRITE) write_event=POLLOUT;
                else return;
            }
        }
        if (!to_local.size() && (pending || (ready&(read_event|POLLHUP)))) {
            int n=SSL_read(tls,to_local.data.data(),to_local.data.size());
            if (n>0) { to_local.end=n; last=Clock::now(); read_event=POLLIN; }
            else {
                int err=SSL_get_error(tls,n);
                if (err==SSL_ERROR_WANT_WRITE) read_event=POLLOUT;
                else if (err==SSL_ERROR_WANT_READ) read_event=POLLIN;
                else eof=true;
            }
        }
    }
    SSL_shutdown(tls);
}
