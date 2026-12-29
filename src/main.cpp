#include "config.hpp"
#include <openssl/ssl.h>
#include <csignal>
#include <iostream>
#include <memory>
#include <thread>
#include <string_view>
#include <pthread.h>
#include <vector>

#include "reactor.hpp"

using Context=std::unique_ptr<SSL_CTX,decltype(&SSL_CTX_free)>;
Context credentials(const Config& c) {
    Context ctx(SSL_CTX_new(TLS_method()),SSL_CTX_free);
    if (!ctx || !SSL_CTX_set_min_proto_version(ctx.get(),TLS1_3_VERSION) ||
        !SSL_CTX_load_verify_locations(ctx.get(),c.ca.c_str(),nullptr) ||
        !SSL_CTX_use_certificate_chain_file(ctx.get(),c.cert.c_str()) ||
        !SSL_CTX_use_PrivateKey_file(ctx.get(),c.key.c_str(),SSL_FILETYPE_PEM) ||
        !SSL_CTX_check_private_key(ctx.get()))
        throw std::runtime_error("TLS credentials unavailable or mismatched");
    SSL_CTX_set_verify(ctx.get(),SSL_VERIFY_PEER|SSL_VERIFY_FAIL_IF_NO_PEER_CERT,nullptr);
    if (c.release_buffers) SSL_CTX_set_mode(ctx.get(),SSL_MODE_RELEASE_BUFFERS);
    // Tickets off by default (no resumable sessions). Opt-in trades the
    // forward-secrecy/session-lifetime guarantees for cheaper reconnects
    // on lossy mobile links; the client only offers a ticketed session.
    SSL_CTX_set_num_tickets(ctx.get(),c.tickets?2:0);
    return ctx;
}

int main(int argc,char** argv) try {
    bool check=argc==3 && std::string_view(argv[1])=="--check";
    if (!check && argc!=2) throw std::runtime_error("usage: ghassan-edge [--check] CONFIG.yaml");
    std::signal(SIGPIPE,SIG_IGN);
    const Config config=load(argv[argc-1]);
    check_limits(config);
    auto cpus=allowed_cpus(config);
    auto ctx=credentials(config);
    if (check) {
        std::cout<<"workers="<<config.workers<<" slots="<<config.capacity*config.workers
                 <<" pool_bytes="<<config.pool_bytes()*config.workers<<'\n';
        return 0;
    }
    sigset_t signals;
    sigemptyset(&signals);
    for (int sig:{SIGTERM,SIGINT,SIGUSR1}) sigaddset(&signals,sig);
    if (pthread_sigmask(SIG_BLOCK,&signals,nullptr))
        throw std::runtime_error("could not block control signals");
    Fd listener(config.edge?endpoint_ex(config.ip.c_str(),config.fallback_ip.c_str(),config.expected_ip.c_str(),config.dns_server.c_str(),config.tunnel,true,config.nodelay,config.backlog):-1);
    Fd ingress(config.edge?endpoint_ex(config.ingress_ip.c_str(),config.fallback_ip.c_str(),config.expected_ip.c_str(),config.dns_server.c_str(),config.local,true,config.nodelay,config.backlog):-1);
    if (config.edge && (listener.n<0 || ingress.n<0)) throw std::runtime_error("listen failed");
    Control control;
    std::atomic<bool> failed=false;
    std::vector<std::jthread> pool;
    try {
        for (int i=0;i<config.workers;i++) {
            pool.emplace_back([&,i] {
                try {
                    if (config.pin) pin_worker(cpus[i]);
                    Reactor(config,ctx.get(),listener.n,ingress.n,control,i).run();
                } catch (const std::exception& e) {
                    std::osyncstream(std::cerr)<<"worker "<<i<<": "<<e.what()<<'\n';
                    failed=true;
                    kill(getpid(),SIGTERM);
                }
            });
        }
        int sig=0;
        while (sigwait(&signals,&sig)==0 && sig==SIGUSR1)
            control.snapshot.fetch_add(1,std::memory_order_relaxed);
    } catch (...) {
        control.stop=true;
        throw;
    }
    control.stop=true;
    pool.clear();
    return failed ? 1 : 0;
} catch (const std::exception& e) {
    std::cerr<<e.what()<<'\n';
    return 1;
}
