#include "core/analysis/cfg.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <iterator>
#include <map>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <vector>

#include "core/code/decode.hpp"
#include "core/errors.hpp"
#include "utils/endian.hpp"

namespace twilight::analysis {

namespace {

constexpr std::size_t switch_window = 8;
constexpr std::size_t load_window = 16;
constexpr std::size_t switch_max_entries = 1024;
constexpr std::size_t switch_min_entries = 3;
constexpr std::size_t run_history = 32;
constexpr int max_nesting = 3;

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

bool writes(const decoded_t& d, reg_t reg) {
    const auto& ops = d.info.operands;
    return !ops.empty() && ops[0].type == operand_type_t::reg && ops[0].reg == reg && d.mnemonic != "cmp" &&
           d.mnemonic != "test";
}

std::optional<std::uint64_t> rip_target(const decoded_t& d) {
    for (const operand_t& op : d.info.operands)
        if (op.type == operand_type_t::mem && op.rip_relative)
            return d.address + d.bytes.size() + static_cast<std::uint64_t>(op.value);
    return std::nullopt;
}

class walker_t {
public:
    walker_t(const image_t& image, std::uint64_t begin, std::uint64_t end) : image_(image), begin_(begin), end_(end) {}

    void add_leader(std::uint64_t addr) {
        if (leaders_.insert(addr).second)
            leader_journal_.push_back(addr);
    }

    void run(std::uint64_t start, int depth) {
        std::vector<std::uint64_t> work{start};
        while (!work.empty()) {
            std::uint64_t addr = work.back();
            work.pop_back();
            std::vector<std::uint64_t> line;
            for (;;) {
                if (!in_function(addr))
                    break;
                if (code_.count(addr) != 0) {
                    add_leader(addr);
                    break;
                }

                decoded_t d = code::decode(image_.handle_readable(addr), addr);
                const std::uint64_t next = addr + d.bytes.size();
                if (next > end_)
                    throw decode_error_t("instruction at " + hex(addr) + " crosses the end of its function");
                check_overlap(addr, d.bytes.size());
                const insn_info_t info = d.info;
                record(addr, std::move(d));

                line.push_back(addr);
                if (line.size() > run_history)
                    line.erase(line.begin());

                if (!is_terminator(info)) {
                    addr = next;
                    continue;
                }
                if ((info.branch == branch_type_t::jump || info.branch == branch_type_t::conditional) &&
                    info.relative && in_function(info.target)) {
                    add_leader(info.target);
                    work.push_back(info.target);
                }
                if (info.branch == branch_type_t::jump && !info.relative && depth < max_nesting)
                    follow_switch(line, depth);
                if (info.branch == branch_type_t::conditional) {
                    add_leader(next);
                    addr = next;
                    continue;
                }
                break;
            }
        }
    }

    const std::map<std::uint64_t, decoded_t>& code() const noexcept { return code_; }
    const std::set<std::uint64_t>& leaders() const noexcept { return leaders_; }
    const std::vector<switch_table_t>& tables() const noexcept { return tables_; }

private:
    const image_t& image_;
    std::uint64_t begin_;
    std::uint64_t end_;
    std::map<std::uint64_t, decoded_t> code_;
    std::set<std::uint64_t> leaders_;
    std::vector<std::uint64_t> code_journal_;
    std::vector<std::uint64_t> leader_journal_;
    std::vector<switch_table_t> tables_;

    bool in_function(std::uint64_t addr) const noexcept { return addr >= begin_ && addr < end_; }

    void check_overlap(std::uint64_t addr, std::size_t length) const {
        const auto next = code_.lower_bound(addr);
        if (next != code_.end() && next->first < addr + length)
            throw decode_error_t("instruction at " + hex(addr) + " overlaps the instruction at " + hex(next->first));
        if (next != code_.begin()) {
            const auto prev = std::prev(next);
            if (prev->first + prev->second.bytes.size() > addr)
                throw decode_error_t("control flow enters the instruction at " + hex(prev->first) + " at " + hex(addr));
        }
    }

    void record(std::uint64_t addr, decoded_t decoded) {
        code_.emplace(addr, std::move(decoded));
        code_journal_.push_back(addr);
    }

    void rollback(std::size_t code_mark, std::size_t leader_mark) {
        for (std::size_t i = code_journal_.size(); i-- > code_mark;)
            code_.erase(code_journal_[i]);
        code_journal_.resize(code_mark);
        for (std::size_t i = leader_journal_.size(); i-- > leader_mark;)
            leaders_.erase(leader_journal_[i]);
        leader_journal_.resize(leader_mark);
    }

    // Recovers the targets of a MSVC style switch: the entry is loaded from a table, added to a
    // base, and jumped to. The table is read while its entries stay inside this function.
    std::optional<std::vector<std::uint64_t>> resolve_switch(const std::vector<std::uint64_t>& line,
                                                             switch_table_t& info) const {
        const decoded_t& jump = code_.at(line.back());
        if (jump.info.operands.empty() || jump.info.operands[0].type != operand_type_t::reg)
            return std::nullopt;
        const reg_t target = jump.info.operands[0].reg;
        const std::size_t last = line.size() - 1;
        auto ins = [&](std::size_t index) -> const decoded_t& { return code_.at(line[index]); };

        std::optional<std::size_t> add_index;
        reg_t base{};
        for (std::size_t back = 1; back <= switch_window && back <= last; ++back) {
            const decoded_t& d = ins(last - back);
            if (d.mnemonic == "add" && d.info.operands.size() == 2 &&
                d.info.operands[0].type == operand_type_t::reg && d.info.operands[0].reg == target &&
                d.info.operands[1].type == operand_type_t::reg) {
                add_index = last - back;
                base = d.info.operands[1].reg;
                break;
            }
        }
        if (!add_index)
            return std::nullopt;

        std::optional<std::size_t> load_index;
        for (std::size_t back = 1; back <= switch_window && back <= *add_index; ++back) {
            const decoded_t& d = ins(*add_index - back);
            if (!writes(d, target))
                continue;
            const auto& ops = d.info.operands;
            if ((d.mnemonic == "mov" || d.mnemonic == "movsxd") && ops.size() == 2 &&
                ops[1].type == operand_type_t::mem && ops[1].size == 32 && ops[1].has_index && ops[1].scale == 4)
                load_index = *add_index - back;
            break;
        }
        if (!load_index)
            return std::nullopt;

        const decoded_t& load = ins(*load_index);
        const operand_t& mem = load.info.operands[1];
        std::uint64_t table = image_.handle_image_base();
        if (mem.rip_relative) {
            table = *rip_target(load);
        } else if (mem.has_base) {
            std::optional<std::uint64_t> base_value;
            for (std::size_t back = 1; back <= load_window && back <= *load_index; ++back) {
                const decoded_t& d = ins(*load_index - back);
                if (!writes(d, mem.base))
                    continue;
                if (d.mnemonic == "lea")
                    base_value = rip_target(d);
                break;
            }
            if (base_value)
                table = *base_value + static_cast<std::uint64_t>(mem.value);
            else
                table = image_.handle_image_base() + static_cast<std::uint64_t>(mem.value);
        } else {
            table = static_cast<std::uint64_t>(mem.value);
        }

        std::uint64_t value_base = image_.handle_image_base();
        for (std::size_t back = 1; back <= load_window && back <= *add_index; ++back) {
            const decoded_t& d = ins(*add_index - back);
            if (!writes(d, base))
                continue;
            if (d.mnemonic == "lea")
                if (const auto v = rip_target(d))
                    value_base = *v;
            break;
        }

        std::vector<std::uint64_t> targets;
        for (std::size_t i = 0; i < switch_max_entries; ++i) {
            std::span<const std::uint8_t> bytes;
            try {
                bytes = image_.handle_readable(table + 4 * i);
            } catch (const error_t&) {
                break;
            }
            if (bytes.size() < 4)
                break;
            const auto entry = static_cast<std::int32_t>(utils::read_le32(bytes, 0));
            const std::uint64_t target_addr = value_base + static_cast<std::uint64_t>(static_cast<std::int64_t>(entry));
            if (!in_function(target_addr))
                break;
            targets.push_back(target_addr);
        }
        if (targets.empty())
            return std::nullopt;
        info.table = table;
        info.base = value_base;
        info.entries = targets.size();
        return targets;
    }

    // Walks each table target. A target that conflicts with code already decoded ends the table,
    // and the table is dropped entirely when fewer than switch_min_entries targets are accepted.
    void follow_switch(const std::vector<std::uint64_t>& line, int depth) {
        switch_table_t info;
        const std::optional<std::vector<std::uint64_t>> targets = resolve_switch(line, info);
        if (!targets)
            return;
        const std::size_t table_code = code_journal_.size();
        const std::size_t table_leaders = leader_journal_.size();
        const std::size_t table_tables = tables_.size();
        std::size_t accepted = 0;
        for (std::uint64_t target : *targets) {
            const std::size_t code_mark = code_journal_.size();
            const std::size_t leader_mark = leader_journal_.size();
            const std::size_t tables_mark = tables_.size();
            try {
                run(target, depth + 1);
                add_leader(target);
                ++accepted;
            } catch (const error_t&) {
                rollback(code_mark, leader_mark);
                tables_.resize(tables_mark);
                break;
            }
        }
        if (accepted < switch_min_entries) {
            rollback(table_code, table_leaders);
            tables_.resize(table_tables);
        } else {
            tables_.push_back(info);
        }
    }
};

}

namespace {

// Builds the blocks of one function. Throws error_t when the function's bytes cannot be analysed.
// The caller clears whatever was added before the throw.
void analyse(const image_t& image, function_t& fn) {
    const std::uint64_t begin = fn.handle_addr();
    const std::uint64_t end = begin + fn.handle_size();
    auto in_function = [&](std::uint64_t addr) { return addr >= begin && addr < end; };

    walker_t walker(image, begin, end);
    walker.add_leader(begin);
    walker.run(begin, 0);
    const std::map<std::uint64_t, decoded_t>& code = walker.code();
    const std::set<std::uint64_t>& leaders = walker.leaders();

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
    for (const switch_table_t& t : walker.tables())
        fn.handle_add_switch_table(t);
}

}

void build_blocks(const image_t& image, function_t& fn) {
    if (fn.handle_is_skipped())
        return;
    try {
        analyse(image, fn);
    } catch (const error_t& e) {
        // One bad function must not stop the image from loading. It keeps no blocks, and the reason is kept.
        fn.handle_mark_skipped(e.what());
    }
}

}
