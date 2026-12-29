#pragma once
#include <charconv>
#include <fstream>
#include <map>
#include <stdexcept>
#include <string>
#include <arpa/inet.h>

struct Config {
    bool edge;
    std::string ip, ca, cert, key, peer;
    int tunnel, local, workers, idle;
    int capacity=32, buffer_bytes=16384, warm=4, backlog=256, udp_port=0, window_kb=64;
    int drain_seconds=5, handshake_limit=0, status_seconds=0;
    std::string public_domain="";
    bool nodelay=true, pin=false, release_buffers=false, tickets=false;
    // Edge: ingress bind host (IP literal or DNS name). Agent: origin host.
    // Defaults to loopback; set 0.0.0.0 or a public host for real exposure.
    std::string ingress_ip="127.0.0.1";
    // Optional failover / pinning for the tunnel endpoint (see net.hpp).
    std::string fallback_ip="", expected_ip="", dns_server="";
    size_t pool_bytes() const { return size_t(capacity)*buffer_bytes*2; }
};

// Strict flat YAML subset. Reject unsupported syntax instead of ignoring fields.
inline Config load(const char* path) {
    std::ifstream file(path);
    if (!file) throw std::runtime_error("cannot open config");
    std::map<std::string,std::string> fields;
    for (std::string line; std::getline(file,line);) {
        if (line.ends_with('\r')) line.pop_back();
        if (line.empty() || line.starts_with('#')) continue;
        auto pos = line.find(": ");
        if (pos == std::string::npos || pos == 0 || pos+2 == line.size() ||
            line.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-./",pos+2)
                != std::string::npos ||
            !fields.emplace(line.substr(0,pos),line.substr(pos+2)).second)
            throw std::runtime_error("invalid or duplicate config entry");
    }
    auto take = [&](const char* key) {
        auto node = fields.extract(key);
        if (node.empty()) throw std::runtime_error(std::string("missing ")+key);
        return node.mapped();
    };
    auto number = [&](const char* key,int limit) {
        auto s = take(key);
        int n{};
        auto [end,ec] = std::from_chars(s.data(),s.data()+s.size(),n);
        if (ec != std::errc{} || end != s.data()+s.size() || n < 1 || n > limit)
            throw std::runtime_error(std::string("invalid ")+key);
        return n;
    };
    auto role = take("role");
    if (role != "edge" && role != "agent") throw std::runtime_error("invalid role");
    Config c{role=="edge",take("tunnel_ip"),take("ca"),take("cert"),take("key"),
             take("peer"),number("tunnel_port",65535),number("local_port",65535),
             number("workers",64),number("idle_seconds",3600)};
    if (fields.contains("streams_per_worker")) c.capacity=number("streams_per_worker",256);
    if (!c.edge && fields.contains("max_handshakes"))
        throw std::runtime_error("max_handshakes belongs on edge only");
    c.handshake_limit=fields.contains("max_handshakes") ?
        number("max_handshakes",c.capacity) : c.capacity;
    auto flag = [&](const char* key,bool fallback) {
        if (!fields.contains(key)) return fallback;
        auto value=take(key);
        if (value=="true") return true;
        if (value=="false") return false;
        throw std::runtime_error(std::string("invalid ")+key);
    };
    c.nodelay=flag("tcp_nodelay",true);
    c.pin=flag("pin_workers",false);
    c.release_buffers=flag("release_tls_buffers",false);
    c.tickets=flag("tls_tickets",false);
    if (fields.contains("buffer_bytes")) {
        c.buffer_bytes=number("buffer_bytes",16384);
        if (c.buffer_bytes<1024 || (c.buffer_bytes & (c.buffer_bytes-1)))
            throw std::runtime_error("buffer_bytes must be a power of two in 1024..16384");
    }
    if (fields.contains("udp_port")) {
        auto s=take("udp_port");
        int n=-1;
        auto [end,ec]=std::from_chars(s.data(),s.data()+s.size(),n);
        if (ec!=std::errc{} || end!=s.data()+s.size() || n<0 || n>65535)
            throw std::runtime_error("invalid udp_port");
        c.udp_port=n;
    }
    if (fields.contains("fallback_ip")) c.fallback_ip=take("fallback_ip");
    if (fields.contains("expected_ip")) {
        c.expected_ip=take("expected_ip");
        in_addr ea{};
        if (inet_pton(AF_INET,c.expected_ip.c_str(),&ea)!=1)
            throw std::runtime_error("invalid expected_ip (IPv4 literal required)");
    }
    if (fields.contains("dns_server")) {
        c.dns_server=take("dns_server");
        in_addr da{};
        if (inet_pton(AF_INET,c.dns_server.c_str(),&da)!=1)
            throw std::runtime_error("invalid dns_server (IPv4 literal required)");
    }
    if (fields.contains("ingress_ip")) {
        c.ingress_ip=take("ingress_ip");
        if (c.ingress_ip.empty()) throw std::runtime_error("invalid ingress_ip");
    }
    if (fields.contains("public_domain")) c.public_domain=take("public_domain");
    if (fields.contains("status_seconds")) c.status_seconds=number("status_seconds",3600);
    if (fields.contains("window_kb")) c.window_kb=number("window_kb",1024);
    if (c.window_kb<16) throw std::runtime_error("window_kb must be at least 16");
    if (fields.contains("drain_seconds")) c.drain_seconds=number("drain_seconds",120);
    if (fields.contains("listen_backlog")) c.backlog=number("listen_backlog",65535);
    if (fields.contains("warm_tunnels")) c.warm=number("warm_tunnels",c.capacity);
    if (fields.contains("pool_limit_mib")) {
        auto limit=size_t(number("pool_limit_mib",1024))<<20;
        if (c.pool_bytes()*c.workers>limit)
            throw std::runtime_error("worker buffers exceed pool_limit_mib");
    }
    // tunnel_ip / ingress_ip / fallback_ip may be DNS names, not only literals.
    if (!fields.empty() || c.ip.empty() || c.ingress_ip.empty() ||
        (c.edge && c.local==c.tunnel)) throw std::runtime_error("check addresses, ports and keys");
    return c;
}
