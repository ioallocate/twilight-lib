#pragma once

#include <cstdint>
#include <span>
#include <string>
#include <vector>

#include "core/code/insn_info.hpp"

namespace twilight {

struct decoded_t {
    std::uint64_t address = 0;
    std::vector<std::uint8_t> bytes;
    std::string mnemonic;
    insn_info_t info;
};

namespace code {

decoded_t decode(std::span<const std::uint8_t> bytes, std::uint64_t address);

}

}
