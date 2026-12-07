#pragma once

#include <cstdint>

namespace twilight {

enum class section_flags_t : std::uint32_t { read = 1, write = 2, execute = 4 };

constexpr section_flags_t operator|(section_flags_t a, section_flags_t b) noexcept {
    return static_cast<section_flags_t>(static_cast<std::uint32_t>(a) | static_cast<std::uint32_t>(b));
}

constexpr section_flags_t operator&(section_flags_t a, section_flags_t b) noexcept {
    return static_cast<section_flags_t>(static_cast<std::uint32_t>(a) & static_cast<std::uint32_t>(b));
}

constexpr bool has_flag(section_flags_t value, section_flags_t flag) noexcept {
    return (value & flag) == flag;
}

}

namespace twilight::pe {

enum class directory_type_t : std::uint8_t {
    exports = 0,
    imports = 1,
    resources = 2,
    exception = 3,
    security = 4,
    relocations = 5,
    debug = 6,
    tls = 9,
    load_config = 10,
};

enum class parse_error_type_t : std::uint8_t {
    not_a_pe,
    truncated,
    unsupported_machine,
    not_pe32_plus,
    bad_section,
    bad_directory,
};

}
