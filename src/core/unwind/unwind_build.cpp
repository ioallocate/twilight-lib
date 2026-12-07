#include "core/unwind/unwind_build.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <string>

#include "core/code/decode.hpp"
#include "core/code/operand.hpp"
#include "core/code/registers.hpp"
#include "core/errors.hpp"

namespace twilight {

namespace {

constexpr std::uint8_t unwind_version = 1;
constexpr std::uint8_t op_push_nonvol = 0;
constexpr std::uint8_t op_alloc_large = 1;
constexpr std::uint8_t op_alloc_small = 2;
constexpr std::uint8_t op_set_fpreg = 3;
constexpr std::uint32_t alloc_small_limit = 128;
constexpr std::uint32_t alloc_large_limit = 0x7FFF8;
constexpr std::size_t runtime_entry_size = 12;
constexpr std::size_t unwind_header_size = 4;

struct node_t {
    std::uint8_t offset;
    std::uint8_t op;
    std::uint8_t info;
    std::vector<std::uint16_t> extra;
};

void append_le(std::vector<std::uint8_t>& out, std::uint64_t value, std::size_t width) {
    for (std::size_t i = 0; i < width; ++i)
        out.push_back(static_cast<std::uint8_t>(value >> (8 * i)));
}

std::uint8_t checked_offset(std::size_t pos, const std::string& who) {
    if (pos > 255)
        throw unwind_error_t(who + ": the prolog is longer than 255 bytes");
    return static_cast<std::uint8_t>(pos);
}

bool is_reg(const operand_t& op, reg_t r) {
    return op.handle_is_register() && op.reg == r;
}

}

std::vector<std::uint8_t> encode_frame(const frame_t& frame, std::span<const std::uint8_t> code, std::uint64_t addr,
                                       std::string_view name) {
    const std::string who = "function '" + std::string(name) + "'";
    if (frame.frame_register && *frame.frame_register == reg_t::rsp)
        throw unwind_error_t(who + ": the frame register cannot be rsp");
    if (!frame.frame_register && frame.frame_offset != 0)
        throw unwind_error_t(who + ": a frame offset needs a frame register");
    if (frame.frame_offset > 15)
        throw unwind_error_t(who + ": the frame offset is more than 15 units of 16 bytes");
    if (frame.stack_alloc % 8 != 0)
        throw unwind_error_t(who + ": the stack allocation is not a multiple of 8");
    for (reg_t r : frame.pushed)
        if (r == reg_t::rsp)
            throw unwind_error_t(who + ": rsp cannot be pushed in a frame");

    auto describe = [](const decoded_t& d) {
        std::string text = d.mnemonic + " (";
        for (std::uint8_t b : d.bytes) {
            static const char* hex = "0123456789abcdef";
            text += hex[b >> 4];
            text += hex[b & 15];
            text += " ";
        }
        text.back() = ')';
        return text;
    };

    auto mismatch = [&](const std::string& expected) {
        return unwind_error_t(who + ": the code at its start does not match the declared frame (expected " +
                              expected + ")");
    };

    std::vector<node_t> nodes;
    std::size_t pos = 0;
    auto next = [&](const std::string& expected) {
        if (pos >= code.size())
            throw mismatch(expected + ", but the function ends");
        try {
            return code::decode(code.subspan(pos), addr + pos);
        } catch (const decode_error_t&) {
            throw mismatch(expected + ", but the bytes do not decode");
        }
    };

    for (reg_t r : frame.pushed) {
        const std::string expected = "push of register " + std::to_string(static_cast<int>(r));
        const decoded_t d = next(expected);
        if (d.mnemonic != "push" || d.info.operands.size() != 1 || !is_reg(d.info.operands[0], r))
            throw mismatch(expected + ", found " + describe(d));
        pos += d.bytes.size();
        nodes.push_back({checked_offset(pos, who), op_push_nonvol, static_cast<std::uint8_t>(r), {}});
    }

    if (frame.stack_alloc != 0) {
        const std::string expected = "sub rsp, " + std::to_string(frame.stack_alloc);
        const decoded_t d = next(expected);
        if (d.mnemonic != "sub" || d.info.operands.size() != 2 || !is_reg(d.info.operands[0], reg_t::rsp) ||
            !d.info.operands[1].handle_is_immediate() || d.info.operands[1].handle_imm() != frame.stack_alloc)
            throw mismatch(expected + ", found " + describe(d));
        pos += d.bytes.size();
        node_t n{checked_offset(pos, who), op_alloc_small, 0, {}};
        const std::uint32_t a = frame.stack_alloc;
        if (a <= alloc_small_limit) {
            n.info = static_cast<std::uint8_t>(a / 8 - 1);
        } else if (a <= alloc_large_limit) {
            n.op = op_alloc_large;
            n.info = 0;
            n.extra = {static_cast<std::uint16_t>(a / 8)};
        } else {
            n.op = op_alloc_large;
            n.info = 1;
            n.extra = {static_cast<std::uint16_t>(a & 0xFFFFu), static_cast<std::uint16_t>(a >> 16)};
        }
        nodes.push_back(std::move(n));
    }

    if (frame.frame_register) {
        const reg_t fp = *frame.frame_register;
        const auto disp = static_cast<std::int64_t>(frame.frame_offset) * 16;
        const std::string expected = "lea of the frame register at rsp + " + std::to_string(disp);
        const decoded_t d = next(expected);
        bool ok = false;
        if (d.info.operands.size() == 2 && is_reg(d.info.operands[0], fp)) {
            const operand_t& src = d.info.operands[1];
            if (d.mnemonic == "mov" && disp == 0 && is_reg(src, reg_t::rsp))
                ok = true;
            if (d.mnemonic == "lea" && src.handle_is_memory() && src.has_base && src.base == reg_t::rsp &&
                !src.has_index && src.value == disp)
                ok = true;
        }
        if (!ok)
            throw mismatch(expected + ", found " + describe(d));
        pos += d.bytes.size();
        nodes.push_back({checked_offset(pos, who), op_set_fpreg, 0, {}});
    }

    std::size_t slots = 0;
    for (const node_t& n : nodes)
        slots += 1 + n.extra.size();
    if (slots > 255)
        throw unwind_error_t(who + ": the frame needs more unwind codes than one entry can hold");

    std::vector<std::uint8_t> out;
    out.push_back(unwind_version);
    out.push_back(static_cast<std::uint8_t>(pos));
    out.push_back(static_cast<std::uint8_t>(slots));
    out.push_back(frame.frame_register ? static_cast<std::uint8_t>(static_cast<std::uint8_t>(*frame.frame_register) |
                                                                   (frame.frame_offset << 4))
                                       : 0);
    for (auto it = nodes.rbegin(); it != nodes.rend(); ++it) {
        out.push_back(it->offset);
        out.push_back(static_cast<std::uint8_t>(it->op | (it->info << 4)));
        for (std::uint16_t slot : it->extra)
            append_le(out, slot, 2);
    }
    return out;
}

std::size_t prolog_size_of(std::span<const std::uint8_t> info) {
    if (info.size() < unwind_header_size)
        throw unwind_error_t("unwind info is too short to hold its header");
    return info[1];
}

bool has_handler_or_chain(std::span<const std::uint8_t> info) {
    if (info.empty())
        throw unwind_error_t("unwind info is empty");
    return (info[0] >> 3) != 0;
}

std::vector<std::uint8_t> serialize_runtime_table(std::vector<runtime_entry_t> entries) {
    std::stable_sort(entries.begin(), entries.end(),
                     [](const runtime_entry_t& a, const runtime_entry_t& b) { return a.begin < b.begin; });
    std::vector<std::uint8_t> out;
    out.reserve(entries.size() * runtime_entry_size);
    for (const runtime_entry_t& e : entries) {
        append_le(out, e.begin, 4);
        append_le(out, e.end, 4);
        append_le(out, e.info, 4);
    }
    return out;
}

}
