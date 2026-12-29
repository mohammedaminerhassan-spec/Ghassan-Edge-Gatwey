#pragma once
#include <arpa/inet.h>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <netdb.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/random.h>
#include <unistd.h>
#include <vector>

// --- Real domain / DNS / IP support ---------------------------------------
// Hosts may be IPv4 literals or DNS names. Resolution runs on every
// dial/bind, so a changed A record is picked up on the next reconnect.
// endpoint_ex additionally supports:
//   fallback       second host tried when the first cannot be reached
//   expected_ip    pin: only addresses equal to this expected IPv4 are used
//                  (a name that resolves elsewhere — hijack or collision —
//                  is skipped and the next candidate is tried)
//   dns_server     explicit resolver (IPv4) queried directly over UDP/53;
//                  empty means "system resolver" via getaddrinfo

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

// Minimal DNS A query against an explicit server. Returns false on any
// transport/parse failure; out receives every A record in the answer.
inline bool dns_a_query(const char* host,const char* server_ip,int port,
                        std::vector<sockaddr_in>& out) {
    int fd=socket(AF_INET,SOCK_DGRAM|SOCK_CLOEXEC,0);
    if (fd<0) return false;
    timeval tv{2,0};
    setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&tv,sizeof tv);
    setsockopt(fd,SOL_SOCKET,SO_SNDTIMEO,&tv,sizeof tv);
    sockaddr_in dst{};
    dst.sin_family=AF_INET;
    dst.sin_port=htons(53);
    if (inet_pton(AF_INET,server_ip,&dst.sin_addr)!=1) { close(fd); return false; }
    uint8_t pkt[512]{};
    uint16_t id{};
    if (getrandom(&id,sizeof id,0)!=sizeof id || connect(fd,reinterpret_cast<sockaddr*>(&dst),sizeof dst)<0) { close(fd); return false; }
    auto w16=[&](size_t off,uint16_t v){ pkt[off]=uint8_t(v>>8); pkt[off+1]=uint8_t(v); };
    w16(0,id); w16(2,0x0100); w16(4,1); // RD, one question
    size_t pos=12;
    for (const char* p=host; ; ) {
        const char* dot=std::strchr(p,'.');
        size_t len=dot?size_t(dot-p):std::strlen(p);
        if (!len) break;
        if (len>63 || pos+1+len+5>sizeof pkt) { close(fd); return false; }
        pkt[pos++]=uint8_t(len);
        std::memcpy(pkt+pos,p,len); pos+=len;
        if (!dot) break;
        p=dot+1;
    }
    if (pos+5>sizeof pkt) { close(fd); return false; }
    pkt[pos++]=0;
    w16(pos,1); w16(pos+2,1); pos+=4; // A, IN
    if (send(fd,pkt,pos,0)<0) { close(fd); return false; }
    uint8_t buf[2048]{};
    ssize_t n=recv(fd,buf,sizeof buf,0);
    close(fd);
    if (n<12) return false;
    auto r16=[&](size_t off){ return uint16_t((unsigned(buf[off])<<8)|buf[off+1]); };
    if (r16(0)!=id || (r16(2)&0xFA0F)!=0x8000 || r16(4)!=1 ||
        size_t(n)<pos || std::memcmp(pkt+12,buf+12,pos-12)!=0) return false;
    uint16_t qd=r16(4), an=r16(6);
    size_t off=12;
    auto skip_name=[&]() {
        while (off<size_t(n)) {
            uint8_t len=buf[off++];
            if (!len) return true;
            if (len&0xC0) { ++off; return off<=size_t(n); }
            off+=len;
        }
        return false;
    };
    for (uint16_t i=0;i<qd;i++) { if (!skip_name() || off+4>size_t(n)) return false; off+=4; }
    for (uint16_t i=0;i<an;i++) {
        if (!skip_name() || off+10>size_t(n)) break;
        uint16_t type=r16(off), rdlen=r16(off+8);
        size_t rd=off+10;
        if (type==1 && r16(off+2)==1 && rdlen==4 && rd+4<=size_t(n)) {
            sockaddr_in a{};
            a.sin_family=AF_INET;
            a.sin_port=htons(uint16_t(port));
            std::memcpy(&a.sin_addr,buf+rd,4);
            out.push_back(a);
        }
        off=rd+rdlen;
    }
    return !out.empty();
}

inline void resolve_candidates(const char* host,int port,const char* dns_server,
                               std::vector<sockaddr_in>& out) {
    sockaddr_in one{};
    if (inet_pton(AF_INET,host,&one.sin_addr)==1) {
        one.sin_family=AF_INET;
        one.sin_port=htons(uint16_t(port));
        out.push_back(one);
        return;
    }
    if (dns_server && dns_server[0]) { dns_a_query(host,dns_server,port,out); return; }
    char service[8];
    std::snprintf(service,sizeof service,"%d",port);
    addrinfo hints{};
    hints.ai_family=AF_INET;
    hints.ai_socktype=SOCK_STREAM;
    addrinfo* res=nullptr;
    if (getaddrinfo(host,service,&hints,&res)!=0) return;
    for (addrinfo* r=res;r;r=r->ai_next)
        if (r->ai_family==AF_INET && r->ai_addrlen>=sizeof(sockaddr_in))
            out.push_back(*reinterpret_cast<sockaddr_in*>(r->ai_addr));
    freeaddrinfo(res);
}

inline bool ip_matches(const sockaddr_in& a,const char* expected) {
    if (!expected || !expected[0]) return true;
    char buf[INET_ADDRSTRLEN]{};
    return inet_ntop(AF_INET,&a.sin_addr,buf,sizeof buf) && std::strcmp(buf,expected)==0;
}

inline int endpoint_ex(const char* ip,const char* fallback,const char* expected,
                       const char* dns_server,int port,bool server,bool nodelay,int backlog=0) {
    const char* hosts[2]={ip,fallback};
    for (const char* host : hosts) {
        if (!host || !host[0]) continue;
        std::vector<sockaddr_in> candidates;
        resolve_candidates(host,port,dns_server,candidates);
        for (const sockaddr_in& addr : candidates) {
            if (!ip_matches(addr,expected)) continue; // collision/hijack: try next
            int fd=socket(AF_INET,SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK,0);
            if (fd<0) return -1;
            int yes=1;
            if (nodelay && setsockopt(fd,IPPROTO_TCP,TCP_NODELAY,&yes,sizeof yes)<0) { close(fd); continue; }
            auto* sa=reinterpret_cast<const sockaddr*>(&addr);
            if (server) {
                setsockopt(fd,SOL_SOCKET,SO_REUSEADDR,&yes,sizeof yes);
                if (bind(fd,sa,sizeof addr)==0 && listen(fd,backlog)==0) return fd;
            } else if (connect(fd,sa,sizeof addr)==0 || errno==EINPROGRESS) return fd;
            close(fd);
        }
    }
    return -1;
}

inline int endpoint(const char* ip,int port,bool server,bool nodelay,int backlog=0) {
    return endpoint_ex(ip,"","", "",port,server,nodelay,backlog);
}
