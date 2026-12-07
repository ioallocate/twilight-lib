#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

#include "core/code/conditions.hpp"
#include "core/code/mnemonic.hpp"
#include "core/code/operand.hpp"
#include "core/layout/item.hpp"
#include "core/layout/label.hpp"
#include "core/layout/types.hpp"
#include "core/runtime/api_types.hpp"
#include "core/runtime/feature_types.hpp"

namespace twilight {

class image_t;
class function_t;
class basic_block_t;
class instruction_t;
class section_t;

class emitter_t {
public:
    emitter_t(image_t* image, function_t* function, basic_block_t* block, std::size_t index);

    static operand_t handle_reg8(reg_t r);
    static operand_t handle_reg16(reg_t r);
    static operand_t handle_reg32(reg_t r);
    static operand_t handle_mem(reg_t base, std::int32_t disp);
    static operand_t handle_index_ptr(reg_t base, reg_t index, std::uint8_t scale);
    static operand_t handle_byte_ptr(operand_t op);
    static operand_t handle_word_ptr(operand_t op);
    static operand_t handle_dword_ptr(operand_t op);
    static operand_t handle_qword_ptr(operand_t op);
    static operand_t handle_gs_qword(std::uint32_t offset);
    static operand_t handle_rip(label_t* target);
    static operand_t handle_section_addr(const section_t* section);

    label_t* handle_label();
    void handle_bind(label_t* label);
    bool handle_is_bound(const label_t* label) const;

    void handle_mov(operand_t dst, operand_t src);
    void handle_lea(operand_t dst, operand_t src);
    void handle_movzx(operand_t dst, operand_t src);
    void handle_push(operand_t src);
    void handle_pop(operand_t dst);
    void handle_add(operand_t dst, operand_t src);
    void handle_sub(operand_t dst, operand_t src);
    void handle_imul(operand_t dst, operand_t src);
    void handle_xor(operand_t dst, operand_t src);
    void handle_and(operand_t dst, operand_t src);
    void handle_or(operand_t dst, operand_t src);
    void handle_inc(operand_t dst);
    void handle_shl(operand_t dst, operand_t count);
    void handle_shr(operand_t dst, operand_t count);
    void handle_ror(operand_t dst, operand_t count);
    void handle_neg(operand_t dst);
    void handle_sar(operand_t dst, operand_t count);
    void handle_dec(operand_t dst);
    void handle_add_scaled(operand_t dst, operand_t src, std::uint8_t scale);
    void handle_cmp(operand_t a, operand_t b);
    void handle_test(operand_t a, operand_t b);
    void handle_pushfq();
    void handle_popfq();
    void handle_rdtsc();
    void handle_nop();
    void handle_ud2();
    void handle_ret();

    void handle_jmp(label_t* target, branch_size_t size = branch_size_t::auto_);
    void handle_jcc(condition_t cond, label_t* target, branch_size_t size = branch_size_t::auto_);
    void handle_je(label_t* target);
    void handle_jne(label_t* target);
    void handle_jz(label_t* target);
    void handle_jnz(label_t* target);
    void handle_call(label_t* target);
    void handle_call_function(function_t* fn);
    void handle_call_feature(feature_t slot);
    void handle_call_api(api_t api, std::span<const operand_t> args = {});
    void handle_call_address(reg_t target, std::span<const operand_t> args = {});
    operand_t handle_api_addr(api_t api) const;

    void handle_emit_encoded(instruction_t* insn);
    void handle_emit_raw(std::span<const std::uint8_t> bytes);

private:
    void insert(item_t* item);
    void load_arguments(std::span<const operand_t> args);
    void emit(mnemonic_t mnemonic, std::vector<operand_t> operands);
    void emit_branch(branch_kind_t kind, condition_t condition, target_t target, branch_size_t size);

    image_t* image_;
    function_t* function_;
    basic_block_t* block_;
    std::size_t index_;
};

}
