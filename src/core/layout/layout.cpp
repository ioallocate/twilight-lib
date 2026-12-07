#include "core/layout/layout.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <limits>

#include "core/code/operand.hpp"
#include "core/code/zydis_bridge.hpp"
#include "core/errors.hpp"
#include "core/model/basic_block.hpp"
#include "core/model/function.hpp"
#include "core/model/instruction.hpp"

namespace twilight {

namespace {

constexpr std::uint64_t function_alignment = 16;
constexpr std::uint8_t padding_byte = 0xCC;

std::uint64_t align_up(std::uint64_t value, std::uint64_t alignment) {
    return (value + alignment - 1) / alignment * alignment;
}

bool fits_int8(std::int64_t v) {
    return v >= std::numeric_limits<std::int8_t>::min() && v <= std::numeric_limits<std::int8_t>::max();
}

bool fits_int32(std::int64_t v) {
    return v >= std::numeric_limits<std::int32_t>::min() && v <= std::numeric_limits<std::int32_t>::max();
}

std::uint64_t branch_length(branch_kind_t kind, branch_size_t form) {
    if (form == branch_size_t::short_)
        return 2;
    return kind == branch_kind_t::conditional ? 6 : 5;
}

void put_le(std::vector<std::uint8_t>& out, std::size_t offset, std::uint64_t value, std::size_t width) {
    for (std::size_t i = 0; i < width; ++i)
        out[offset + i] = static_cast<std::uint8_t>(value >> (8 * i));
}

const operand_t* rip_operand(const instruction_t& insn) {
    for (const operand_t& op : insn.handle_info().operands)
        if (op.type == operand_type_t::mem && op.rip_relative)
            return &op;
    return nullptr;
}

}

layout_t::layout_t(const std::vector<function_t*>& functions, std::uint64_t base) : base_(base), end_(base) {
    gather(functions);
    relax();
    encode();
}

void layout_t::gather(const std::vector<function_t*>& functions) {
    for (function_t* fn : functions) {
        function_index_[fn] = placed_.size();
        aligned_.insert(placed_.size());
        for (basic_block_t* bb : fn->handle_blocks()) {
            block_index_[bb] = placed_.size();
            for (const item_t* item : bb->handle_items())
                add_item(*item);
        }
        function_end_[fn] = placed_.size();
    }
}

void layout_t::add_item(const item_t& item) {
    const std::size_t index = placed_.size();
    placed_t p{};
    p.item = &item;

    switch (item.type) {
    case item_type_t::label:
        p.role = role_t::marker;
        label_index_[item.label] = index;
        break;
    case item_type_t::bytes:
        p.role = role_t::fixed;
        p.bytes = item.bytes;
        break;
    case item_type_t::original: {
        const instruction_t* insn = item.insn;
        const insn_info_t& info = insn->handle_info();
        p.insn = insn;
        p.bytes.assign(insn->handle_bytes().begin(), insn->handle_bytes().end());
        insn_index_[insn] = index;
        original_index_[insn->handle_addr()] = index;

        const bool control = info.branch == branch_type_t::jump || info.branch == branch_type_t::conditional ||
                             info.branch == branch_type_t::call;
        if (control && info.relative) {
            p.role = role_t::branch;
            p.kind = info.branch == branch_type_t::conditional ? branch_kind_t::conditional
                     : info.branch == branch_type_t::call      ? branch_kind_t::call
                                                               : branch_kind_t::jump;
            p.condition = info.condition;
            p.target.kind = target_kind_t::address;
            p.target.address = info.target;
        } else if (const operand_t* rip = rip_operand(*insn)) {
            p.role = role_t::rip;
            p.disp_offset = code::bridge::rip_displacement_offset(p.bytes);
            if (p.disp_offset == code::bridge::no_displacement)
                throw layout_error_t("rip-relative operand without a displacement field");
            p.target.kind = target_kind_t::address;
            p.target.address = insn->handle_addr() + p.bytes.size() + static_cast<std::uint64_t>(rip->value);
        } else {
            p.role = role_t::fixed;
        }
        break;
    }
    case item_type_t::branch:
        p.role = role_t::branch;
        p.kind = item.branch;
        p.condition = item.condition;
        p.size_policy = item.size_policy;
        p.target = item.target;
        break;
    case item_type_t::rip:
        p.role = role_t::rip;
        p.bytes = item.bytes;
        p.disp_offset = item.disp_offset;
        p.target = item.target;
        break;
    }

    if (p.role == role_t::branch) {
        if (p.kind == branch_kind_t::call && p.size_policy == branch_size_t::short_)
            throw layout_error_t("a call has no short form");
        const bool want_near = p.size_policy == branch_size_t::near_ || p.kind == branch_kind_t::call;
        p.form = want_near ? branch_size_t::near_ : branch_size_t::short_;
    }
    if (p.role == role_t::marker)
        p.size = 0;
    else if (p.role == role_t::branch)
        p.size = branch_length(p.kind, p.form);
    else
        p.size = p.bytes.size();

    placed_.push_back(std::move(p));
}

std::uint64_t layout_t::resolve(const target_t& target, bool code_reference) const {
    switch (target.kind) {
    case target_kind_t::label: {
        const auto it = label_index_.find(target.label);
        if (it == label_index_.end())
            throw layout_error_t("label is not bound");
        return placed_[it->second].addr;
    }
    case target_kind_t::function: {
        const auto it = function_index_.find(target.function);
        if (it == function_index_.end())
            return target.function->handle_addr();
        return it->second < placed_.size() ? placed_[it->second].addr : end_;
    }
    case target_kind_t::address: {
        if (code_reference) {
            const auto it = original_index_.find(target.address);
            if (it != original_index_.end())
                return placed_[it->second].addr;
        }
        return target.address;
    }
    case target_kind_t::none:
        break;
    }
    throw layout_error_t("reference without a target");
}

void layout_t::assign_addresses() {
    std::uint64_t a = base_;
    for (std::size_t i = 0; i < placed_.size(); ++i) {
        if (aligned_.count(i) != 0)
            a = align_up(a, function_alignment);
        placed_[i].addr = a;
        a += placed_[i].size;
    }
    end_ = a;
}

void layout_t::relax() {
    for (;;) {
        assign_addresses();
        bool changed = false;
        for (placed_t& p : placed_) {
            if (p.role != role_t::branch || p.size_policy != branch_size_t::auto_ || p.form != branch_size_t::short_)
                continue;
            const auto disp = static_cast<std::int64_t>(resolve(p.target, true)) -
                              static_cast<std::int64_t>(p.addr + branch_length(p.kind, branch_size_t::short_));
            if (!fits_int8(disp)) {
                p.form = branch_size_t::near_;
                p.size = branch_length(p.kind, branch_size_t::near_);
                changed = true;
            }
        }
        if (!changed)
            break;
    }

    for (const placed_t& p : placed_) {
        if (p.role != role_t::branch || p.size_policy != branch_size_t::short_)
            continue;
        const auto disp = static_cast<std::int64_t>(resolve(p.target, true)) -
                          static_cast<std::int64_t>(p.addr + p.size);
        if (!fits_int8(disp))
            throw layout_error_t("a short branch cannot reach its target");
    }
}

void layout_t::encode() {
    bytes_.assign(static_cast<std::size_t>(end_ - base_), padding_byte);

    for (const placed_t& p : placed_) {
        const auto off = static_cast<std::size_t>(p.addr - base_);
        switch (p.role) {
        case role_t::marker:
            break;
        case role_t::fixed:
            std::copy(p.bytes.begin(), p.bytes.end(), bytes_.begin() + static_cast<std::ptrdiff_t>(off));
            if (p.item != nullptr) {
                for (const item_fixup_t& f : p.item->fixups) {
                    const std::uint64_t value = resolve(f.target, false);
                    const bool wide = f.kind == fixup_type_t::abs64;
                    put_le(bytes_, off + f.offset, value, wide ? 8 : 4);
                    relocations_.push_back({p.addr + f.offset, wide});
                }
            }
            break;
        case role_t::rip: {
            std::copy(p.bytes.begin(), p.bytes.end(), bytes_.begin() + static_cast<std::ptrdiff_t>(off));
            const auto disp = static_cast<std::int64_t>(resolve(p.target, true)) -
                              static_cast<std::int64_t>(p.addr + p.size);
            if (!fits_int32(disp))
                throw layout_error_t("rip-relative target is out of range");
            put_le(bytes_, off + p.disp_offset, static_cast<std::uint64_t>(disp), 4);
            break;
        }
        case role_t::branch: {
            const std::uint64_t target = resolve(p.target, true);
            const auto disp = static_cast<std::int64_t>(target) - static_cast<std::int64_t>(p.addr + p.size);
            const auto cond = static_cast<std::uint8_t>(p.condition);
            if (p.form == branch_size_t::short_) {
                if (!fits_int8(disp))
                    throw layout_error_t("a short branch cannot reach its target");
                bytes_[off] = p.kind == branch_kind_t::conditional ? static_cast<std::uint8_t>(0x70 | cond) : 0xEB;
                bytes_[off + 1] = static_cast<std::uint8_t>(disp);
            } else {
                if (!fits_int32(disp))
                    throw layout_error_t("branch target is out of range");
                std::size_t at = off;
                if (p.kind == branch_kind_t::conditional) {
                    bytes_[at++] = 0x0F;
                    bytes_[at++] = static_cast<std::uint8_t>(0x80 | cond);
                } else {
                    bytes_[at++] = p.kind == branch_kind_t::call ? 0xE8 : 0xE9;
                }
                put_le(bytes_, at, static_cast<std::uint64_t>(disp), 4);
            }
            break;
        }
        }
    }
}

std::uint64_t layout_t::handle_addr(const function_t* fn) const {
    const auto it = function_index_.find(fn);
    if (it == function_index_.end())
        throw layout_error_t("function is not part of this layout");
    return it->second < placed_.size() ? placed_[it->second].addr : end_;
}

std::uint64_t layout_t::handle_end(const function_t* fn) const {
    const auto it = function_end_.find(fn);
    if (it == function_end_.end())
        throw layout_error_t("function is not part of this layout");
    const std::size_t start = function_index_.at(fn);
    if (it->second == start)
        return handle_addr(fn);
    const placed_t& last = placed_[it->second - 1];
    return last.addr + last.size;
}

std::uint64_t layout_t::handle_addr(const basic_block_t* bb) const {
    const auto it = block_index_.find(bb);
    if (it == block_index_.end())
        throw layout_error_t("block is not part of this layout");
    return it->second < placed_.size() ? placed_[it->second].addr : end_;
}

std::uint64_t layout_t::handle_addr(const label_t* label) const {
    const auto it = label_index_.find(label);
    if (it == label_index_.end())
        throw layout_error_t("label is not bound in this layout");
    return placed_[it->second].addr;
}

std::size_t layout_t::handle_size_of(const instruction_t* insn) const {
    const auto it = insn_index_.find(insn);
    if (it == insn_index_.end())
        throw layout_error_t("instruction is not part of this layout");
    return static_cast<std::size_t>(placed_[it->second].size);
}

branch_size_t layout_t::handle_branch_size(const instruction_t* insn) const {
    const auto it = insn_index_.find(insn);
    if (it == insn_index_.end())
        throw layout_error_t("instruction is not part of this layout");
    const placed_t& p = placed_[it->second];
    return p.role == role_t::branch ? p.form : branch_size_t::auto_;
}

}
