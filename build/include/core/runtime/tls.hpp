#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

#include "core/pe/structs.hpp"

namespace twilight {

struct tls_directory_t {
    std::uint64_t start_raw = 0;
    std::uint64_t end_raw = 0;
    std::uint64_t index = 0;
    std::uint32_t zero_fill = 0;
    std::uint32_t characteristics = 0;
    std::vector<std::uint64_t> callbacks;
};

std::optional<tls_directory_t> read_tls_directory(const pe::file_t& f, std::span<const std::uint8_t> file);

struct tls_block_t {
    std::vector<std::uint8_t> bytes;
    std::vector<std::size_t> pointer_offsets;
};

inline constexpr std::size_t tls_directory_offset = 8;
inline constexpr std::size_t tls_directory_size = 40;

std::size_t tls_block_size(std::size_t callback_count);

tls_block_t build_tls_block(std::uint64_t section_va, const std::optional<tls_directory_t>& existing,
                            const std::vector<std::uint64_t>& callbacks);

}
