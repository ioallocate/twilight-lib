#pragma once

#include <cstddef>
#include <cstdint>

namespace twilight {

enum class fixup_type_t : std::uint8_t { rel8, rel32, rip32, abs32, abs64, secrel };

struct target_ref_t {
    enum class type_t { label, section, function, api, symbol } type;
    std::uint64_t id;
};

struct fixup_site_t {
    std::size_t offset;
    fixup_type_t type;
    target_ref_t target;
};

}
