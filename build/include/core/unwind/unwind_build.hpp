#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>
#include <vector>

#include "core/unwind/frame.hpp"

namespace twilight {

struct runtime_entry_t {
    std::uint32_t begin;
    std::uint32_t end;
    std::uint32_t info;
};

std::vector<std::uint8_t> encode_frame(const frame_t& frame, std::span<const std::uint8_t> code, std::uint64_t addr,
                                       std::string_view name);

std::size_t prolog_size_of(std::span<const std::uint8_t> info);

bool has_handler_or_chain(std::span<const std::uint8_t> info);

std::vector<std::uint8_t> serialize_runtime_table(std::vector<runtime_entry_t> entries);

}
