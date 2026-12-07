#pragma once

#include <cstdint>

namespace twilight::peb {

inline constexpr std::uint32_t teb_self = 0x30;
inline constexpr std::uint32_t peb = 0x60;

inline constexpr std::uint32_t being_debugged = 0x02;
inline constexpr std::uint32_t ldr = 0x18;

}
