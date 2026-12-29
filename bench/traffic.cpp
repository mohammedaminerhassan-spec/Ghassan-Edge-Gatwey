// Loopback-only closed-loop HTTP/1.1 test. One request in flight per socket.
// Origin and driver live in this binary. They never share a gateway process.
#include <algorithm>
#include <arpa/inet.h>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <netinet/tcp.h>
#include <poll.h>
#include <string_view>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <vector>

namespace {
using Clock = std::chrono::steady_clock;
constexpr std::string_view request = "GET /ping HTTP/1.1\r\nHost: localhost\r\n\r\n";
constexpr std::string_view response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK";

[[noreturn]] void fail(const char* what) {
    std::cerr << "benchmark failed: " << what << '\n';
    std::exit(1);
}

void transmit(int fd, std::string_view message) {
    while (!message.empty()) {
        auto n=send(fd,message.data(),message.size(),MSG_NOSIGNAL);
        if (n<=0) fail("send");
        message.remove_prefix(n);
    }
}

void verify(int fd, std::string_view expected) {
    char buf[128];
    auto n=recv(fd,buf,expected.size(),MSG_WAITALL);
    if (n!=static_cast<ssize_t>(expected.size()) || std::memcmp(buf,expected.data(),expected.size()))
        fail("unexpected message or disconnect");
}

void origin(int listener, int clients, int rounds) {
    std::vector<pollfd> fds{{listener,POLLIN,0}};
    fds.reserve(clients+1);
    std::vector<int> remaining(clients+1,rounds);
    for (int total=clients*rounds;total>0;) {
        if (poll(fds.data(),fds.size(),10000)<=0) fail("origin timeout");
        for (size_t i=1;i<fds.size();i++) {
            if (!fds[i].revents) continue;
            verify(fds[i].fd,request);
            transmit(fds[i].fd,response);
            if (--remaining[i]==0) fds[i].fd=-1;
            --total;
        }
        if (fds[0].revents) {
            int fd=accept(listener,nullptr,nullptr);
            if (fd<0 || int(fds.size())>clients) fail("accept");
            fds.push_back({fd,POLLIN,0});
        }
    }
}
} // namespace

int main(int argc,char** argv) {
    if (argc!=5) fail("expected origin_port ingress_port clients requests_per_client");
    int port=std::atoi(argv[1]), dest=std::atoi(argv[2]);
    int clients=std::atoi(argv[3]), rounds=std::atoi(argv[4]);
    if (clients<1 || clients>1024 || rounds<1 || rounds>5000000/clients) fail("load out of range");
    constexpr int warmup=100;
    sockaddr_in addr{};
    addr.sin_family=AF_INET;
    addr.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
    addr.sin_port=htons(port);
    int listener=socket(AF_INET,SOCK_STREAM,0);
    int one=1;
    setsockopt(listener,SOL_SOCKET,SO_REUSEADDR,&one,sizeof one);
    setsockopt(listener,IPPROTO_TCP,TCP_NODELAY,&one,sizeof one);
    if (bind(listener,reinterpret_cast<sockaddr*>(&addr),sizeof addr) || listen(listener,1024))
        fail("bind");
    std::thread server(origin,listener,clients,rounds+warmup);
    addr.sin_port=htons(dest);
    std::vector<pollfd> fds;
    for (int i=0;i<clients;i++) {
        int fd=socket(AF_INET,SOCK_STREAM,0);
        setsockopt(fd,IPPROTO_TCP,TCP_NODELAY,&one,sizeof one);
        if (connect(fd,reinterpret_cast<sockaddr*>(&addr),sizeof addr)) fail("connect");
        fds.push_back({fd,POLLIN,0});
    }
    std::vector<Clock::time_point> started(clients);
    std::vector<double> samples;
    samples.reserve(clients*rounds);
    for (bool measure:{false,true}) {
        int count=measure ? rounds : warmup;
        std::vector<int> left(clients,count);
        samples.clear();
        if (measure) {
            std::cout << "ready" << std::endl;
            if (std::cin.get()!='g') fail("missing start signal");
        }
        auto begin=Clock::now();
        for (int i=0;i<clients;i++) {
            started[i]=Clock::now();
            transmit(fds[i].fd,request);
        }
        for (int total=clients*count;total>0;) {
            if (poll(fds.data(),fds.size(),10000)<=0) fail("client timeout");
            for (int i=0;i<clients;i++) {
                if (!fds[i].revents) continue;
                verify(fds[i].fd,response);
                auto now=Clock::now();
                samples.push_back(std::chrono::duration<double,std::micro>(now-started[i]).count());
                if (--left[i]) {
                    started[i]=Clock::now();
                    transmit(fds[i].fd,request);
                }
                --total;
            }
        }
        if (measure) {
            auto seconds=std::chrono::duration<double>(Clock::now()-begin).count();
            std::cout << seconds << std::endl;
        }
    }
    server.join();
    std::sort(samples.begin(),samples.end());
    for (int percentile:{50,95,99})
        std::cout << samples[(samples.size()*percentile-1)/100] << ' ';
    std::cout << '\n';
}
