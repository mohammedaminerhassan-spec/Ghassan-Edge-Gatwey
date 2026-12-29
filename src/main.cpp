#include "config.hpp"
#include <openssl/ssl.h>
#include <csignal>
#include <iostream>
#include <memory>
#include <thread>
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
    SSL_CTX_set_num_tickets(ctx.get(),0);
    return ctx;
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
        pool.emplace_back([&]{ Reactor(config,ctx.get(),listener.n,ingress.n).run(); });
    for (auto& thread:pool) thread.join();
} catch (const std::exception& e) {
    std::cerr<<e.what()<<'\n';
    return 1;
}
