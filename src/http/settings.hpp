#pragma once
#include <cstdint>
#include <string>

struct Site {
    uint16_t port, upstream;
    int max_clients;
    std::string host, page, health;
    static Site load(const char* file);
};
