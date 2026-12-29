#pragma once
#include <arpa/inet.h>
#include <cerrno>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <unistd.h>

inline int endpoint(const char* ip,int port,bool server,bool nodelay,int backlog=0) {
    int fd=socket(AF_INET,SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK,0);
    if (fd<0) return -1;
    sockaddr_in addr{};
    addr.sin_family=AF_INET;
    addr.sin_port=htons(port);
    inet_pton(AF_INET,ip,&addr.sin_addr);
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
