#include "core/analysis/cfg.hpp"

#include <cstddef>
#include <iterator>
#include <map>
#include <set>
#include <string>
#include <vector>

#include "core/code/decode.hpp"
#include "core/errors.hpp"

namespace twilight::analysis {

namespace {

std::string hex(std::uint64_t value) {
    static constexpr char digits[] = "0123456789abcdef";
    std::string out = "0x";
    bool started = false;
    for (int shift = 60; shift >= 0; shift -= 4) {
        const auto nibble = static_cast<std::size_t>((value >> shift) & 0xF);
        if (nibble != 0 || started || shift == 0) {
            out.push_back(digits[nibble]);
            started = true;
        }
    }
    return out;
}

bool is_terminator(const insn_info_t& info) {
    return info.branch == branch_type_t::jump || info.branch == branch_type_t::conditional ||
           info.branch == branch_type_t::ret || info.branch == branch_type_t::trap;
}

}

void build_blocks(const image_t& image, function_t& fn) {
    const std::uint64_t begin = fn.handle_addr();
    const std::uint64_t end = begin + fn.handle_size();
    auto in_function = [&](std::uint64_t addr) { return addr >= begin && addr < end; };

    std::map<std::uint64_t, decoded_t> code;
    std::set<std::uint64_t> leaders{begin};
    std::vector<std::uint64_t> work{begin};

    auto check_overlap = [&](std::uint64_t addr, std::size_t length) {
        const auto next = code.lower_bound(addr);
        if (next != code.end() && next->first < addr + length)
            throw decode_error_t("instruction at " + hex(addr) + " overlaps the instruction at " + hex(next->first));
        if (next != code.begin()) {
            const auto prev = std::prev(next);
            if (prev->first + prev->second.bytes.size() > addr)
                throw decode_error_t("control flow enters the instruction at " + hex(prev->first) + " at " +
                                     hex(addr));
        }
    };

    while (!work.empty()) {
        std::uint64_t addr = work.back();
        work.pop_back();
        for (;;) {
            if (!in_function(addr))
                break;
            if (code.count(addr) != 0) {
                leaders.insert(addr);
                break;
            }

            decoded_t d = code::decode(image.handle_readable(addr), addr);
            if (addr + d.bytes.size() > end)
                throw decode_error_t("instruction at " + hex(addr) + " crosses the end of its function");
            check_overlap(addr, d.bytes.size());

            const insn_info_t info = d.info;
            const std::uint64_t next = addr + d.bytes.size();
            code.emplace(addr, std::move(d));

            if (!is_terminator(info)) {
                addr = next;
                continue;
            }
            if ((info.branch == branch_type_t::jump || info.branch == branch_type_t::conditional) &&
                info.relative && in_function(info.target)) {
                leaders.insert(info.target);
                work.push_back(info.target);
            }
            if (info.branch == branch_type_t::conditional) {
                leaders.insert(next);
                addr = next;
                continue;
            }
            break;
        }
    }

    std::vector<std::uint64_t> starts;
    for (std::uint64_t leader : leaders)
        if (code.count(leader) != 0)
            starts.push_back(leader);

    std::map<std::uint64_t, basic_block_t*> block_at;
    for (std::uint64_t leader : starts) {
        basic_block_t* bb = fn.handle_add_block();
        block_at[leader] = bb;
        std::uint64_t addr = leader;
        for (;;) {
            const decoded_t& d = code.at(addr);
            bb->handle_append(fn.handle_add_instruction(d));
            if (is_terminator(d.info))
                break;
            const std::uint64_t next = addr + d.bytes.size();
            if (code.count(next) == 0 || leaders.count(next) != 0)
                break;
            addr = next;
        }
    }

    for (std::uint64_t leader : starts) {
        basic_block_t* bb = block_at.at(leader);
        std::uint64_t last = leader;
        for (const instruction_t* insn : bb->handle_instructions())
            last = insn->handle_addr();
        const decoded_t& d = code.at(last);
        const insn_info_t& info = d.info;
        const std::uint64_t after = last + d.bytes.size();

        auto block_for = [&](std::uint64_t target) -> basic_block_t* {
            const auto it = block_at.find(target);
            return it == block_at.end() ? nullptr : it->second;
        };
        basic_block_t* fallthrough = block_for(after);
        terminator_t* term = bb->handle_terminator();

        switch (info.branch) {
        case branch_type_t::ret:
            term->handle_assign(terminator_type_t::ret, condition_t::o, nullptr, nullptr, nullptr);
            break;
        case branch_type_t::trap:
            term->handle_assign(terminator_type_t::trap, condition_t::o, nullptr, nullptr, nullptr);
            break;
        case branch_type_t::jump:
            if (info.indirect) {
                term->handle_assign(terminator_type_t::indirect, condition_t::o, nullptr, nullptr, nullptr);
                fn.handle_mark_unresolved();
            } else {
                basic_block_t* target = info.relative && in_function(info.target) ? block_for(info.target) : nullptr;
                term->handle_assign(terminator_type_t::jump, condition_t::o, nullptr, nullptr, target);
            }
            break;
        case branch_type_t::conditional: {
            basic_block_t* target = info.relative && in_function(info.target) ? block_for(info.target) : nullptr;
            term->handle_assign(terminator_type_t::conditional, info.condition, target, fallthrough, nullptr);
            if (fallthrough == nullptr)
                fn.handle_mark_unresolved();
            break;
        }
        default:
            term->handle_assign(terminator_type_t::fallthrough, condition_t::o, nullptr, fallthrough, nullptr);
            if (fallthrough == nullptr)
                fn.handle_mark_unresolved();
            break;
        }
    }
}

}
