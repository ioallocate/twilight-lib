#pragma once

#include <cstddef>
#include <cstdint>

namespace twilight::utils {

constexpr bool range_fits(std::size_t offset, std::size_t length, std::size_t total) noexcept {
    return offset <= total && length <= total - offset;
}

constexpr bool is_power_of_two(std::uint64_t value) noexcept {
    return value != 0 && (value & (value - 1)) == 0;
}

}
