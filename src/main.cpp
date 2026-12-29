#include "config.hpp"
#include "relay.hpp"
#include <csignal>
#include <fcntl.h>
#include <iostream>
#include <memory>
#include <thread>
#include <vector>
#include <openssl/err.h>
#include <openssl/x509v3.h>

using namespace std::chrono_literals;
using Context=std::unique_ptr<SSL_CTX,decltype(&SSL_CTX_free)>;
using Session=std::unique_ptr<SSL,decltype(&SSL_free)>;

Context credentials(const Config& c) {
    Context ctx(SSL_CTX_new(TLS_method()),SSL_CTX_free);
    if (!ctx || !SSL_CTX_set_min_proto_version(ctx.get(),TLS1_3_VERSION) ||
        !SSL_CTX_load_verify_locations(ctx.get(),c.ca.c_str(),nullptr) ||
        !SSL_CTX_use_certificate_chain_file(ctx.get(),c.cert.c_str()) ||
        !SSL_CTX_use_PrivateKey_file(ctx.get(),c.key.c_str(),SSL_FILETYPE_PEM) ||
        !SSL_CTX_check_private_key(ctx.get()))
        throw std::runtime_error("TLS credentials unavailable or mismatched");
    SSL_CTX_set_verify(ctx.get(),SSL_VERIFY_PEER|SSL_VERIFY_FAIL_IF_NO_PEER_CERT,nullptr);
    SSL_CTX_set_num_tickets(ctx.get(),0);
    return ctx;
}

int endpoint(const char* ip,int port,bool server) {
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
        if (errno==EINPROGRESS) {
            pollfd p{fd,POLLOUT,0};
            int error=0;
            socklen_t size=sizeof error;
            if (poll(&p,1,3000)>0 && !getsockopt(fd,SOL_SOCKET,SO_ERROR,&error,&size) && !error)
                return fd;
        }
    }
    close(fd);
    return -1;
}

int incoming(int fd,int timeout) {
    pollfd p{fd,POLLIN,0};
    return poll(&p,1,timeout)>0 ? accept4(fd,nullptr,nullptr,SOCK_CLOEXEC|SOCK_NONBLOCK) : -1;
}

// Bound setup time even when a peer trickles handshake bytes.
template<class Operation>
bool perform(SSL* s,int seconds,Operation op) {
    using namespace std::chrono;
    auto deadline=steady_clock::now()+std::chrono::seconds(seconds);
    for (;;) {
        ERR_clear_error();
        int n=op();
        if (n==1) return true;
        int error=SSL_get_error(s,n);
        if (error!=SSL_ERROR_WANT_READ && error!=SSL_ERROR_WANT_WRITE) return false;
        pollfd p{SSL_get_fd(s),short(error==SSL_ERROR_WANT_READ?POLLIN:POLLOUT),0};
        auto left=duration_cast<milliseconds>(deadline-steady_clock::now()).count();
        if (left<=0 || poll(&p,1,left)<=0) return false;
    }
}

void worker(const Config& c,SSL_CTX* ctx,int listener,int ingress) {
    int delay=100;
    for (;;) {
        if (!c.edge && delay>100) std::this_thread::sleep_for(std::chrono::milliseconds(delay));
        delay=std::min(delay*2,5000);
        Fd remote(c.edge ? incoming(listener,-1) : endpoint(c.ip.c_str(),c.tunnel,false));
        if (remote.n<0) {
            if (c.edge && errno!=EAGAIN) std::this_thread::sleep_for(100ms);
            continue;
        }
        Session session(SSL_new(ctx),SSL_free);
        SSL* s=session.get();
        if (!s || !SSL_set_fd(s,remote.n)) continue;
        SSL_set_hostflags(s,X509_CHECK_FLAG_NO_WILDCARDS|X509_CHECK_FLAG_NEVER_CHECK_SUBJECT);
        if (!SSL_set1_host(s,c.peer.c_str())) continue;
        if (!perform(s,5,[&]{return c.edge?SSL_accept(s):SSL_connect(s);})) {
            std::cerr<<"tunnel handshake failed\n";
            continue;
        }
        char marker='G';
        if (c.edge) {
            // Only an authenticated agent may claim a local connection.
            int client=-1;
            while (client<0) {
                pollfd fds[]={{remote.n,POLLIN,0},{ingress,POLLIN,0}};
                if (poll(fds,2,1000)<0 || fds[0].revents) break;
                if (fds[1].revents&POLLIN) client=incoming(ingress,0);
            }
            Fd local(client);
            if (local.n>=0 && perform(s,3,[&]{return SSL_write(s,&marker,1);}))
                relay(s,local.n,c.idle);
        } else {
            if (!perform(s,3600,[&]{return SSL_read(s,&marker,1);}) || marker!='G') continue;
            Fd local(endpoint("127.0.0.1",c.local,false));
            if (local.n<0) { std::cerr<<"origin unavailable\n"; continue; }
            relay(s,local.n,c.idle);
        }
        delay=100;
    }
}

int main(int argc,char** argv) try {
    if (argc!=2) throw std::runtime_error("usage: ghassan-edge CONFIG.yaml");
    std::signal(SIGPIPE,SIG_IGN);
    const Config config=load(argv[1]);
    auto ctx=credentials(config);
    Fd listener(config.edge?endpoint(config.ip.c_str(),config.tunnel,true):-1);
    Fd ingress(config.edge?endpoint("127.0.0.1",config.local,true):-1);
    if (config.edge && (listener.n<0 || ingress.n<0)) throw std::runtime_error("listen failed");
    std::vector<std::thread> pool;
    for (int i=0;i<config.workers;i++)
        pool.emplace_back(worker,std::cref(config),ctx.get(),listener.n,ingress.n);
    for (auto& thread:pool) thread.join();
} catch (const std::exception& e) {
    std::cerr<<e.what()<<'\n';
    return 1;
}
