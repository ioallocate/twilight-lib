#pragma once

#include <cstdint>

namespace twilight {

class label_t;
class function_t;

enum class branch_size_t : std::uint8_t { auto_, short_, near_ };

enum class target_kind_t : std::uint8_t { none, label, function, address };

struct target_t {
    target_kind_t kind = target_kind_t::none;
    label_t* label = nullptr;
    function_t* function = nullptr;
    std::uint64_t address = 0;
};

}
