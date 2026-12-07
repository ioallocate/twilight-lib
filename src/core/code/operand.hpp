#pragma once

#include <cstdint>

#include "core/code/registers.hpp"

namespace twilight {

enum class operand_type_t : std::uint8_t { none, reg, imm, mem, other };

enum class segment_t : std::uint8_t { none, es, cs, ss, ds, fs, gs };

struct operand_t {
    operand_type_t type = operand_type_t::none;
    reg_t reg = reg_t::rax;
    bool has_base = false;
    reg_t base = reg_t::rax;
    bool has_index = false;
    reg_t index = reg_t::rax;
    std::uint8_t scale = 1;
    bool has_displacement = false;
    bool rip_relative = false;
    segment_t segment = segment_t::none;
    std::int64_t value = 0;
    std::uint16_t size = 0;
    bool is_address = false;
    std::uintptr_t reference = 0;

    operand_t() = default;
    operand_t(reg_t r) : type(operand_type_t::reg), reg(r), size(64) {}
    operand_t(std::int64_t v) : type(operand_type_t::imm), value(v) {}

    bool handle_is_register() const noexcept { return type == operand_type_t::reg; }
    bool handle_is_immediate() const noexcept { return type == operand_type_t::imm; }
    bool handle_is_memory() const noexcept { return type == operand_type_t::mem; }
    reg_t handle_reg() const noexcept { return reg; }
    std::int64_t handle_imm() const noexcept { return value; }
    bool handle_has_base() const noexcept { return has_base; }
    reg_t handle_base() const noexcept { return base; }
    bool handle_has_index() const noexcept { return has_index; }
    reg_t handle_index() const noexcept { return index; }
    std::uint8_t handle_scale() const noexcept { return scale; }
    std::int64_t handle_disp() const noexcept { return value; }
    bool handle_is_rip_relative() const noexcept { return rip_relative; }
    segment_t handle_segment() const noexcept { return segment; }
    std::uint16_t handle_size() const noexcept { return size; }
};

}
