#pragma once
#include "config.hpp"
#include <atomic>
#include <csignal>
#include <iostream>
#include <mutex>
#include <openssl/ssl.h>
#include <sched.h>
#include <sys/resource.h>
#include <syncstream>
#include <vector>

// One resumable agent session shared by all workers, guarded by the mutex.
// Offering is destructive (take()): a ticket is used by at most one
// handshake, matching TLS 1.3 single-use expectations.
struct SharedSession {
    std::mutex mutex;
    SSL_SESSION* session=nullptr;
    // Tickets are single-use: take() moves the stored session out (leaving
    // the slot empty), so exactly one handshake can offer it. Concurrent
    // dials fall back to a full handshake, and a ticket the peer has since
    // invalidated (e.g. after an edge restart) is discarded instead of
    // being offered forever. Caller owns the returned reference.
    SSL_SESSION* take() {
        std::lock_guard<std::mutex> lock(mutex);
        SSL_SESSION* taken=session;
        session=nullptr;
        return taken;
    }
    void put(SSL_SESSION* fresh) { // takes ownership of one reference
        if (!fresh) return;
        SSL_SESSION* stale=nullptr;
        {
            std::lock_guard<std::mutex> lock(mutex);
            stale=session;
            session=fresh;
        }
        if (stale) SSL_SESSION_free(stale);
    }
    ~SharedSession() { if (session) SSL_SESSION_free(session); }
    SharedSession()=default; // explicit: a deleted copy ctor suppresses the implicit default
    SharedSession(const SharedSession&)=delete;
    SharedSession& operator=(const SharedSession&)=delete;
};

struct Control {
    std::atomic<bool> stop{false};
    std::atomic<unsigned> snapshot{0};
    SharedSession client_session;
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
