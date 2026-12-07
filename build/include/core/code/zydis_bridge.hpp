#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

#include "core/code/insn_info.hpp"
#include "core/code/mnemonic.hpp"
#include "core/code/operand.hpp"

namespace twilight::code::bridge {

struct raw_decode_t {
    std::size_t length = 0;
    std::string mnemonic;
    insn_info_t info;
};

bool decode_raw(std::span<const std::uint8_t> bytes, std::uint64_t address, raw_decode_t& out);

std::vector<std::uint8_t> reencode(std::span<const std::uint8_t> bytes, std::uint64_t address);

std::vector<std::uint8_t> encode_general(mnemonic_t mnemonic, std::span<const operand_t> operands,
                                         std::uint16_t size_bits);

constexpr std::size_t no_displacement = static_cast<std::size_t>(-1);

std::size_t rip_displacement_offset(std::span<const std::uint8_t> bytes);

}
