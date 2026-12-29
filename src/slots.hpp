#pragma once

#include <array>
#include <bit>
#include <cstdint>

// One bit per stream. At most four candidate words even at maximum capacity.
// A slot appears in at most one of the free/ready sets.
class SlotSet {
    std::array<uint64_t,4> bits{};
    unsigned occupied=0;
public:
    void add(unsigned slot) {
        unsigned word=slot/64;
        bits[word] |= uint64_t{1}<<(slot%64);
        occupied |= 1u<<word;
    }
    void remove(unsigned slot) {
        unsigned word=slot/64;
        bits[word] &= ~(uint64_t{1}<<(slot%64));
        if (!bits[word]) occupied &= ~(1u<<word);
    }
    bool empty() const { return !occupied; }
    int first() const {
        if (!occupied) return -1;
        int word=std::countr_zero(occupied);
        return 64*word+std::countr_zero(bits[word]);
    }
};
