#pragma once

#include <cstdint>
#include <vector>

#include "core/code/conditions.hpp"
#include "core/code/operand.hpp"

namespace twilight {

enum class branch_type_t : std::uint8_t { none, jump, conditional, call, ret, trap };

struct reg_effects_t {
    std::uint32_t use = 0;
    std::uint32_t def = 0;
};

struct insn_info_t {
    branch_type_t branch = branch_type_t::none;
    bool indirect = false;
    bool relative = false;
    bool has_condition = false;
    condition_t condition = condition_t::o;
    std::uint64_t target = 0;
    std::vector<operand_t> operands;
    reg_effects_t effects;
};

}
