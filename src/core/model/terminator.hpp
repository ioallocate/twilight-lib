#pragma once

#include <cstdint>

#include "core/code/conditions.hpp"

namespace twilight {

class basic_block_t;

enum class terminator_type_t : std::uint8_t { fallthrough, jump, conditional, ret, indirect, trap };

class terminator_t {
public:
    terminator_type_t handle_type() const noexcept { return type_; }
    bool handle_is_conditional() const noexcept { return type_ == terminator_type_t::conditional; }
    bool handle_is_return() const noexcept { return type_ == terminator_type_t::ret; }
    bool handle_is_indirect() const noexcept { return type_ == terminator_type_t::indirect; }
    condition_t handle_condition() const noexcept { return condition_; }
    basic_block_t* handle_taken() const noexcept { return taken_; }
    basic_block_t* handle_fallthrough() const noexcept { return fallthrough_; }
    basic_block_t* handle_target() const noexcept { return target_; }

    void handle_assign(terminator_type_t type, condition_t condition, basic_block_t* taken,
                       basic_block_t* fallthrough, basic_block_t* target) noexcept {
        type_ = type;
        condition_ = condition;
        taken_ = taken;
        fallthrough_ = fallthrough;
        target_ = target;
    }

private:
    terminator_type_t type_ = terminator_type_t::fallthrough;
    condition_t condition_ = condition_t::o;
    basic_block_t* taken_ = nullptr;
    basic_block_t* fallthrough_ = nullptr;
    basic_block_t* target_ = nullptr;
};

}
