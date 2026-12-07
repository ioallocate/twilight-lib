#pragma once

#include <cstdint>
#include <optional>
#include <vector>

#include "core/code/registers.hpp"

namespace twilight {

struct frame_t {
    std::vector<reg_t> pushed;
    std::uint32_t stack_alloc = 0;
    std::optional<reg_t> frame_register;
    std::uint8_t frame_offset = 0;
};

}
