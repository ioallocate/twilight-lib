#include "core/emitter.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <iterator>
#include <span>
#include <utility>
#include <vector>

#include "core/code/decode.hpp"
#include "core/code/zydis_bridge.hpp"
#include "core/errors.hpp"
#include "core/image.hpp"
#include "core/model/basic_block.hpp"
#include "core/model/function.hpp"
#include "core/model/instruction.hpp"
#include "core/model/section.hpp"
#include "core/runtime/api.hpp"

namespace twilight {

namespace {

constexpr std::uint64_t address_placeholder = 0x1122334455667788ULL;

operand_t sized(operand_t op, std::uint16_t bits) {
    op.size = bits;
    return op;
}

constexpr reg_t api_argument_regs[] = {reg_t::rcx, reg_t::rdx, reg_t::r8, reg_t::r9};

bool reads_register(const operand_t& op, reg_t r) {
    if (op.handle_is_register())
        return op.reg == r;
    if (op.handle_is_memory())
        return (op.has_base && op.base == r) || (op.has_index && op.index == r);
    return false;
}

operand_t label_target_operand(label_t* target) {
    operand_t op{};
    op.reference = reinterpret_cast<std::uintptr_t>(target);
    return op;
}

}

emitter_t::emitter_t(image_t* image, function_t* function, basic_block_t* block, std::size_t index)
    : image_(image), function_(function), block_(block), index_(index) {}

operand_t emitter_t::handle_reg8(reg_t r) {
    return sized(operand_t(r), 8);
}

operand_t emitter_t::handle_reg16(reg_t r) {
    return sized(operand_t(r), 16);
}

operand_t emitter_t::handle_reg32(reg_t r) {
    return sized(operand_t(r), 32);
}

operand_t emitter_t::handle_mem(reg_t base, std::int32_t disp) {
    operand_t op{};
    op.type = operand_type_t::mem;
    op.has_base = true;
    op.base = base;
    op.has_displacement = true;
    op.value = disp;
    return op;
}

operand_t emitter_t::handle_index_ptr(reg_t base, reg_t index, std::uint8_t scale) {
    operand_t op{};
    op.type = operand_type_t::mem;
    op.has_base = true;
    op.base = base;
    op.has_index = true;
    op.index = index;
    op.scale = scale;
    return op;
}

operand_t emitter_t::handle_byte_ptr(operand_t op) {
    return sized(op, 8);
}

operand_t emitter_t::handle_word_ptr(operand_t op) {
    return sized(op, 16);
}

operand_t emitter_t::handle_dword_ptr(operand_t op) {
    return sized(op, 32);
}

operand_t emitter_t::handle_qword_ptr(operand_t op) {
    return sized(op, 64);
}

operand_t emitter_t::handle_gs_qword(std::uint32_t offset) {
    operand_t op{};
    op.type = operand_type_t::mem;
    op.segment = segment_t::gs;
    op.has_displacement = true;
    op.value = offset;
    op.size = 64;
    return op;
}

operand_t emitter_t::handle_rip(label_t* target) {
    operand_t op = label_target_operand(target);
    op.type = operand_type_t::mem;
    op.rip_relative = true;
    op.has_displacement = true;
    return op;
}

operand_t emitter_t::handle_section_addr(const section_t* section) {
    operand_t op{};
    op.type = operand_type_t::imm;
    op.is_address = true;
    op.value = static_cast<std::int64_t>(section->handle_addr());
    op.size = 64;
    return op;
}

label_t* emitter_t::handle_label() {
    return image_->handle_new_label();
}

void emitter_t::handle_bind(label_t* label) {
    if (label == nullptr)
        throw layout_error_t("cannot bind a null label");
    item_t* marker = function_->handle_new_item();
    marker->type = item_type_t::label;
    marker->label = label;
    label->handle_attach(marker);
    insert(marker);
}

bool emitter_t::handle_is_bound(const label_t* label) const {
    return label->handle_is_bound();
}

void emitter_t::handle_mov(operand_t dst, operand_t src) {
    emit(mnemonic_t::mov, {dst, src});
}

void emitter_t::handle_lea(operand_t dst, operand_t src) {
    emit(mnemonic_t::lea, {dst, src});
}

void emitter_t::handle_movzx(operand_t dst, operand_t src) {
    emit(mnemonic_t::movzx, {dst, src});
}

void emitter_t::handle_push(operand_t src) {
    emit(mnemonic_t::push, {src});
}

void emitter_t::handle_pop(operand_t dst) {
    emit(mnemonic_t::pop, {dst});
}

void emitter_t::handle_add(operand_t dst, operand_t src) {
    emit(mnemonic_t::add, {dst, src});
}

void emitter_t::handle_sub(operand_t dst, operand_t src) {
    emit(mnemonic_t::sub, {dst, src});
}

void emitter_t::handle_imul(operand_t dst, operand_t src) {
    emit(mnemonic_t::imul, {dst, src});
}

void emitter_t::handle_xor(operand_t dst, operand_t src) {
    emit(mnemonic_t::xor_, {dst, src});
}

void emitter_t::handle_and(operand_t dst, operand_t src) {
    emit(mnemonic_t::and_, {dst, src});
}

void emitter_t::handle_shl(operand_t dst, operand_t count) {
    emit(mnemonic_t::shl, {dst, count});
}

void emitter_t::handle_shr(operand_t dst, operand_t count) {
    emit(mnemonic_t::shr, {dst, count});
}

void emitter_t::handle_ror(operand_t dst, operand_t count) {
    emit(mnemonic_t::ror, {dst, count});
}

void emitter_t::handle_neg(operand_t dst) {
    emit(mnemonic_t::neg, {dst});
}

void emitter_t::handle_sar(operand_t dst, operand_t count) {
    emit(mnemonic_t::sar, {dst, count});
}

void emitter_t::handle_or(operand_t dst, operand_t src) {
    emit(mnemonic_t::or_, {dst, src});
}

void emitter_t::handle_inc(operand_t dst) {
    emit(mnemonic_t::inc, {dst});
}

void emitter_t::handle_dec(operand_t dst) {
    emit(mnemonic_t::dec, {dst});
}

void emitter_t::handle_add_scaled(operand_t dst, operand_t src, std::uint8_t scale) {
    if (dst.type != operand_type_t::reg || src.type != operand_type_t::reg)
        throw error_t("add_scaled takes two registers");
    const operand_t target = handle_index_ptr(dst.reg, src.reg, scale);
    emit(mnemonic_t::lea, {dst, target});
}

void emitter_t::handle_cmp(operand_t a, operand_t b) {
    emit(mnemonic_t::cmp, {a, b});
}

void emitter_t::handle_test(operand_t a, operand_t b) {
    emit(mnemonic_t::test, {a, b});
}

void emitter_t::handle_pushfq() {
    emit(mnemonic_t::pushfq, {});
}

void emitter_t::handle_popfq() {
    emit(mnemonic_t::popfq, {});
}

void emitter_t::handle_rdtsc() {
    emit(mnemonic_t::rdtsc, {});
}

void emitter_t::handle_nop() {
    emit(mnemonic_t::nop, {});
}

void emitter_t::handle_ud2() {
    emit(mnemonic_t::ud2, {});
}

void emitter_t::handle_ret() {
    emit(mnemonic_t::ret, {});
}

void emitter_t::handle_jmp(label_t* target, branch_size_t size) {
    target_t t{};
    t.kind = target_kind_t::label;
    t.label = target;
    emit_branch(branch_kind_t::jump, condition_t::o, t, size);
}

void emitter_t::handle_jcc(condition_t cond, label_t* target, branch_size_t size) {
    target_t t{};
    t.kind = target_kind_t::label;
    t.label = target;
    emit_branch(branch_kind_t::conditional, cond, t, size);
}

void emitter_t::handle_je(label_t* target) {
    handle_jcc(condition_t::e, target);
}

void emitter_t::handle_jne(label_t* target) {
    handle_jcc(condition_t::ne, target);
}

void emitter_t::handle_jz(label_t* target) {
    handle_jcc(condition_t::e, target);
}

void emitter_t::handle_jnz(label_t* target) {
    handle_jcc(condition_t::ne, target);
}

void emitter_t::handle_call(label_t* target) {
    target_t t{};
    t.kind = target_kind_t::label;
    t.label = target;
    emit_branch(branch_kind_t::call, condition_t::o, t, branch_size_t::auto_);
}

void emitter_t::handle_call_feature(feature_t slot) {
    handle_call_function(image_->handle_feature_routine(slot));
}

void emitter_t::load_arguments(std::span<const operand_t> args) {
    if (args.size() > std::size(api_argument_regs))
        throw error_t("a call takes at most four register arguments");
    std::vector<reg_t> written;
    for (std::size_t i = 0; i < args.size(); ++i) {
        for (reg_t w : written)
            if (reads_register(args[i], w))
                throw error_t("a call argument reads a register that an earlier argument has overwritten");
        handle_mov(operand_t(api_argument_regs[i]), args[i]);
        written.push_back(api_argument_regs[i]);
    }
}

void emitter_t::handle_call_api(api_t api, std::span<const operand_t> args) {
    load_arguments(args);
    handle_push(operand_t(reg_t::rbp));
    handle_mov(operand_t(reg_t::rbp), operand_t(reg_t::rsp));
    handle_and(operand_t(reg_t::rsp), operand_t(-16));
    handle_sub(operand_t(reg_t::rsp), operand_t(32));
    handle_mov(operand_t(reg_t::rax), handle_api_addr(api));
    emit(mnemonic_t::call, {handle_qword_ptr(handle_mem(reg_t::rax, 0))});
    handle_mov(operand_t(reg_t::rsp), operand_t(reg_t::rbp));
    handle_pop(operand_t(reg_t::rbp));
}

void emitter_t::handle_call_address(reg_t target, std::span<const operand_t> args) {
    if (target == reg_t::rsp || target == reg_t::rbp)
        throw error_t("a call target cannot be rsp or rbp");
    for (reg_t arg : api_argument_regs)
        if (target == arg)
            throw error_t("a call target cannot be an argument register");
    load_arguments(args);
    handle_push(operand_t(reg_t::rbp));
    handle_mov(operand_t(reg_t::rbp), operand_t(reg_t::rsp));
    handle_and(operand_t(reg_t::rsp), operand_t(-16));
    handle_sub(operand_t(reg_t::rsp), operand_t(32));
    emit(mnemonic_t::call, {operand_t(target)});
    handle_mov(operand_t(reg_t::rsp), operand_t(reg_t::rbp));
    handle_pop(operand_t(reg_t::rbp));
}
operand_t emitter_t::handle_api_addr(api_t api) const {
    operand_t op{};
    op.type = operand_type_t::imm;
    op.is_address = true;
    op.value = static_cast<std::int64_t>(api_slot_address(image_->handle_imports(), api));
    op.size = 64;
    return op;
}

void emitter_t::handle_call_function(function_t* fn) {
    target_t t{};
    t.kind = target_kind_t::function;
    t.function = fn;
    emit_branch(branch_kind_t::call, condition_t::o, t, branch_size_t::auto_);
}

void emitter_t::handle_emit_encoded(instruction_t* insn) {
    if (insn == nullptr)
        throw error_t("cannot emit a null instruction");
    item_t* item = function_->handle_new_item();
    item->type = item_type_t::original;
    item->insn = insn;
    insert(item);
}

void emitter_t::handle_emit_raw(std::span<const std::uint8_t> bytes) {
    std::size_t offset = 0;
    while (offset < bytes.size()) {
        const decoded_t d = code::decode(bytes.subspan(offset), 0);
        bool rip = false;
        for (const operand_t& op : d.info.operands)
            rip = rip || (op.type == operand_type_t::mem && op.rip_relative);
        if (d.info.relative || rip)
            throw decode_error_t("raw bytes contain a position-dependent instruction");
        offset += d.bytes.size();
    }
    item_t* item = function_->handle_new_item();
    item->type = item_type_t::bytes;
    item->bytes.assign(bytes.begin(), bytes.end());
    insert(item);
}

void emitter_t::insert(item_t* item) {
    block_->handle_insert_item(index_, item);
    ++index_;
}

void emitter_t::emit(mnemonic_t mnemonic, std::vector<operand_t> operands) {
    std::uint16_t size_bits = 0;
    bool rip = false;
    std::uintptr_t rip_reference = 0;
    bool has_address = false;
    std::uint64_t address = 0;
    for (operand_t& op : operands) {
        if (op.type == operand_type_t::reg || (op.type == operand_type_t::mem && op.size != 0))
            size_bits = std::max(size_bits, op.size);
        if (op.type == operand_type_t::mem && op.rip_relative) {
            rip = true;
            rip_reference = op.reference;
            op.value = 0;
        }
        if (op.type == operand_type_t::imm && op.is_address) {
            has_address = true;
            address = static_cast<std::uint64_t>(op.value);
            op.value = static_cast<std::int64_t>(address_placeholder);
            size_bits = 64;
        }
    }

    const std::vector<std::uint8_t> bytes = code::bridge::encode_general(mnemonic, operands, size_bits);
    if (bytes.empty())
        throw error_t("the instruction cannot be encoded with these operands");

    item_t* item = function_->handle_new_item();
    item->bytes = bytes;
    if (rip) {
        item->type = item_type_t::rip;
        item->disp_offset = code::bridge::rip_displacement_offset(bytes);
        if (item->disp_offset == code::bridge::no_displacement)
            throw error_t("rip-relative operand has no displacement field");
        item->target.kind = target_kind_t::label;
        item->target.label = reinterpret_cast<label_t*>(rip_reference);
    } else {
        item->type = item_type_t::bytes;
    }
    if (has_address) {
        item_fixup_t fixup{};
        fixup.offset = bytes.size() - 8;
        fixup.kind = fixup_type_t::abs64;
        fixup.target.kind = target_kind_t::address;
        fixup.target.address = address;
        item->fixups.push_back(fixup);
    }
    insert(item);
}

void emitter_t::emit_branch(branch_kind_t kind, condition_t condition, target_t target, branch_size_t size) {
    item_t* item = function_->handle_new_item();
    item->type = item_type_t::branch;
    item->branch = kind;
    item->condition = condition;
    item->size_policy = size;
    item->target = target;
    insert(item);
}

}
