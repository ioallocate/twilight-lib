#pragma once

#include <cstddef>
#include <cstdint>

namespace twilight {

// A jump table found by analysis. Its entries are 32-bit signed offsets, each relative to `base`.
// Addresses are virtual.
struct switch_table_t {
    std::uint64_t table = 0;
    std::uint64_t base = 0;
    std::size_t entries = 0;
};

}
