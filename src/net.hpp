#pragma once
#include <arpa/inet.h>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <netdb.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <unistd.h>

// Real-IP / DNS support: hosts may be an IPv4 literal or a hostname
// (e.g. ghassanstore.ma). Literals skip DNS; names go through the system
// resolver on every dial/bind, so a changed A record is picked up on the
// next reconnect without restarting.
inline bool resolve_ipv4(const char* host,int port,sockaddr_in& out) {
    if (inet_pton(AF_INET,host,&out.sin_addr)==1) {
        out.sin_family=AF_INET;
        out.sin_port=htons(uint16_t(port));
        return true;
    }
    char service[8];
    std::snprintf(service,sizeof service,"%d",port);
    addrinfo hints{};
    hints.ai_family=AF_INET;
    hints.ai_socktype=SOCK_STREAM;
    addrinfo* res=nullptr;
    if (getaddrinfo(host,service,&hints,&res)!=0 || !res) return false;
    bool ok=res->ai_addrlen>=sizeof out;
    if (ok) out=*reinterpret_cast<sockaddr_in*>(res->ai_addr);
    freeaddrinfo(res);
    return ok;
}

inline int endpoint(const char* ip,int port,bool server,bool nodelay,int backlog=0) {
    int fd=socket(AF_INET,SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK,0);
    if (fd<0) return -1;
    sockaddr_in addr{};
    if (!resolve_ipv4(ip,port,addr)) { close(fd); return -1; }
    auto* sa=reinterpret_cast<sockaddr*>(&addr);
    int yes=1;
    // Linux inherits TCP_NODELAY from the listening socket.
    if (nodelay && setsockopt(fd,IPPROTO_TCP,TCP_NODELAY,&yes,sizeof yes)<0) {
        close(fd);
        return -1;
    }
    if (server) {
        setsockopt(fd,SOL_SOCKET,SO_REUSEADDR,&yes,sizeof yes);
        if (bind(fd,sa,sizeof addr)==0 && listen(fd,backlog)==0) return fd;
    } else if (connect(fd,sa,sizeof addr)==0 || errno==EINPROGRESS) return fd;
    close(fd);
    return -1;
}
