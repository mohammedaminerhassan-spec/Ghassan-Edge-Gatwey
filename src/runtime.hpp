#pragma once
#include "config.hpp"
#include <atomic>
#include <csignal>
#include <iostream>
#include <sched.h>
#include <sys/resource.h>
#include <syncstream>
#include <vector>

struct Control {
    std::atomic<bool> stop{false};
    std::atomic<unsigned> snapshot{0};
};

inline std::vector<int> allowed_cpus(const Config& cfg) {
    std::vector<int> cpus;
    if (!cfg.pin) return cpus;
    cpu_set_t allowed;
    CPU_ZERO(&allowed);
    if (sched_getaffinity(0,sizeof allowed,&allowed)<0)
        throw std::runtime_error("cannot discover allowed CPUs");
    for (int cpu=0;cpu<CPU_SETSIZE;cpu++)
        if (CPU_ISSET(cpu,&allowed)) cpus.push_back(cpu);
    if (int(cpus.size())<cfg.workers)
        throw std::runtime_error("pin_workers needs one allowed logical CPU per worker");
    return cpus;
}

inline void pin_worker(int cpu) {
    cpu_set_t target;
    CPU_ZERO(&target);
    CPU_SET(cpu,&target);
    if (sched_setaffinity(0,sizeof target,&target))
        throw std::runtime_error("CPU affinity unavailable");
}

inline void check_limits(const Config& c) {
    rlimit limit{};
    auto required=rlim_t(8+c.workers*(2*c.capacity+1));
    if (getrlimit(RLIMIT_NOFILE,&limit) || limit.rlim_cur<required)
        throw std::runtime_error("insufficient open file limit, require "+std::to_string(required));
}
