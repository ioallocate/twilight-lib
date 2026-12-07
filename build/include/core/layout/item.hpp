#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

#include "core/code/conditions.hpp"
#include "core/code/fixup_types.hpp"
#include "core/layout/types.hpp"

namespace twilight {

class instruction_t;

enum class item_type_t : std::uint8_t { label, bytes, original, branch, rip };

enum class branch_kind_t : std::uint8_t { jump, conditional, call };

struct item_fixup_t {
    std::size_t offset = 0;
    fixup_type_t kind = fixup_type_t::abs64;
    target_t target;
};

struct item_t {
    item_type_t type = item_type_t::bytes;
    std::vector<std::uint8_t> bytes;
    std::vector<item_fixup_t> fixups;
    instruction_t* insn = nullptr;
    label_t* label = nullptr;
    branch_kind_t branch = branch_kind_t::jump;
    condition_t condition = condition_t::o;
    branch_size_t size_policy = branch_size_t::auto_;
    target_t target;
    std::size_t disp_offset = 0;
};

}
