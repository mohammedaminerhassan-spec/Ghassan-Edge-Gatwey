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
    int capacity=32;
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
    in_addr addr{};
    if (!fields.empty() || inet_pton(AF_INET,c.ip.c_str(),&addr)!=1 ||
        (c.edge && c.local==c.tunnel)) throw std::runtime_error("check addresses, ports and keys");
    return c;
}
