#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>
#include <vector>

#include "core/code/decode.hpp"
#include "core/code/registers.hpp"

namespace twilight {

class function_t;
class basic_block_t;

class instruction_t {
public:
    instruction_t(function_t* function, decoded_t decoded);

    std::uint64_t handle_addr() const;
    std::size_t handle_length() const;
    std::span<const std::uint8_t> handle_bytes() const;
    decoded_t handle_decoded() const;
    basic_block_t* handle_block() const;
    function_t* handle_function() const noexcept { return function_; }
    std::string_view handle_mnemonic() const;
    bool handle_is_add() const;
    bool handle_is_xor() const;
    bool handle_is_mov_imm() const;
    const insn_info_t& handle_info() const;
    std::size_t handle_operand_count() const;
    const operand_t* handle_operand(std::size_t index) const;
    std::vector<reg_t> handle_dead_registers() const;
    bool handle_flags_live() const;

    void handle_assign_block(basic_block_t* block) noexcept { block_ = block; }

private:
    void check_valid() const;

    function_t* function_;
    std::uint64_t generation_;
    decoded_t decoded_;
    basic_block_t* block_ = nullptr;
};

}
