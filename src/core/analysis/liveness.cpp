#include "core/analysis/liveness.hpp"

#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <vector>

#include "core/code/decode.hpp"
#include "core/code/registers.hpp"
#include "core/errors.hpp"
#include "core/layout/item.hpp"
#include "core/layout/types.hpp"
#include "core/model/basic_block.hpp"
#include "core/model/function.hpp"
#include "core/model/instruction.hpp"

namespace twilight {

namespace analysis {

namespace {

constexpr std::uint32_t flags_bit = 1u << 16;
constexpr std::uint32_t all_bits = (1u << 17) - 1;
constexpr std::uint32_t rsp_bit = 1u << 4;
constexpr std::uint32_t preference_order[] = {0, 1, 2, 8, 9, 10, 11, 3, 6, 7, 5, 12, 13, 14, 15};

constexpr std::uint32_t bit(reg_t r) {
    return 1u << static_cast<std::uint32_t>(r);
}

constexpr std::uint32_t return_live = bit(reg_t::rax) | bit(reg_t::rbx) | bit(reg_t::rbp) | bit(reg_t::rsi) |
                                      bit(reg_t::rdi) | bit(reg_t::r12) | bit(reg_t::r13) | bit(reg_t::r14) |
                                      bit(reg_t::r15) | rsp_bit;
constexpr std::uint32_t tail_live = return_live | bit(reg_t::rcx) | bit(reg_t::rdx) | bit(reg_t::r8) |
                                    bit(reg_t::r9);
constexpr std::uint32_t call_uses = bit(reg_t::rcx) | bit(reg_t::rdx) | bit(reg_t::r8) | bit(reg_t::r9);
constexpr std::uint32_t call_defs = bit(reg_t::rax) | bit(reg_t::rcx) | bit(reg_t::rdx) | bit(reg_t::r8) |
                                    bit(reg_t::r9) | bit(reg_t::r10) | bit(reg_t::r11) | flags_bit;

struct node_t {
    const item_t* item = nullptr;
    std::uint32_t use = 0;
    std::uint32_t def = 0;
    std::uint32_t exit = 0;
    std::vector<std::size_t> succ;
};

struct graph_t {
    std::vector<node_t> nodes;
    bool unknown = false;
};

bool bytes_effects(std::span<const std::uint8_t> bytes, std::uint32_t& use, std::uint32_t& def) {
    std::size_t pos = 0;
    while (pos < bytes.size()) {
        decoded_t d;
        try {
            d = code::decode(bytes.subspan(pos), pos);
        } catch (const decode_error_t&) {
            return false;
        }
        use |= d.info.effects.use;
        def |= d.info.effects.def;
        pos += d.bytes.size();
    }
    return true;
}

bool item_effects(const item_t& it, std::uint32_t& use, std::uint32_t& def) {
    switch (it.type) {
    case item_type_t::label:
        return true;
    case item_type_t::original:
        use = it.insn->handle_info().effects.use;
        def = it.insn->handle_info().effects.def;
        return true;
    case item_type_t::bytes:
    case item_type_t::rip:
        return bytes_effects(it.bytes, use, def);
    case item_type_t::branch:
        if (it.branch == branch_kind_t::conditional)
            use = flags_bit;
        else if (it.branch == branch_kind_t::call) {
            use = call_uses;
            def = call_defs;
        }
        return true;
    }
    return false;
}

graph_t build_graph(const function_t& fn) {
    graph_t g;
    const std::vector<basic_block_t*> blocks = fn.handle_blocks();
    std::map<const basic_block_t*, std::size_t> first;
    std::map<const basic_block_t*, std::size_t> count;
    std::map<const label_t*, std::size_t> label_node;
    std::map<std::uint64_t, std::size_t> insn_node;

    for (basic_block_t* b : blocks) {
        first[b] = g.nodes.size();
        const std::vector<item_t*> items = b->handle_items();
        count[b] = items.size();
        for (const item_t* it : items) {
            const std::size_t index = g.nodes.size();
            node_t n;
            n.item = it;
            g.nodes.push_back(n);
            if (it->type == item_type_t::label)
                label_node[it->label] = index;
            if (it->type == item_type_t::original)
                insn_node[it->insn->handle_addr()] = index;
        }
    }

    for (node_t& n : g.nodes)
        if (!item_effects(*n.item, n.use, n.def))
            g.unknown = true;

    auto entry = [&](const basic_block_t* b) -> std::optional<std::size_t> {
        if (b == nullptr)
            return std::nullopt;
        const auto c = count.find(b);
        if (c == count.end() || c->second == 0)
            return std::nullopt;
        return first.at(b);
    };
    auto edge_to = [&](std::optional<std::size_t> target, node_t& n) {
        if (target)
            n.succ.push_back(*target);
        else
            g.unknown = true;
    };

    auto terminator_edges = [&](const basic_block_t* b, node_t& n) {
        const terminator_t* t = b->handle_terminator();
        switch (t->handle_type()) {
        case terminator_type_t::fallthrough:
            edge_to(entry(t->handle_fallthrough()), n);
            break;
        case terminator_type_t::jump:
            if (t->handle_target() != nullptr)
                edge_to(entry(t->handle_target()), n);
            else
                n.exit |= tail_live;
            break;
        case terminator_type_t::conditional:
            if (t->handle_taken() != nullptr)
                edge_to(entry(t->handle_taken()), n);
            else
                n.exit |= tail_live;
            edge_to(entry(t->handle_fallthrough()), n);
            break;
        case terminator_type_t::ret:
            n.exit |= return_live;
            break;
        case terminator_type_t::indirect:
            g.unknown = true;
            break;
        case terminator_type_t::trap:
            break;
        }
    };

    const std::uint64_t fn_begin = fn.handle_addr();
    const std::uint64_t fn_end = fn_begin + fn.handle_size();
    auto target_edges = [&](const target_t& target, node_t& n) {
        switch (target.kind) {
        case target_kind_t::label: {
            const auto it = label_node.find(target.label);
            if (it != label_node.end())
                n.succ.push_back(it->second);
            else
                g.unknown = true;
            break;
        }
        case target_kind_t::address: {
            const auto it = insn_node.find(target.address);
            if (it != insn_node.end())
                n.succ.push_back(it->second);
            else if (target.address < fn_begin || target.address >= fn_end)
                n.exit |= tail_live;
            else
                g.unknown = true;
            break;
        }
        case target_kind_t::function:
            n.exit |= tail_live;
            break;
        case target_kind_t::none:
            g.unknown = true;
            break;
        }
    };

    for (basic_block_t* b : blocks) {
        const std::size_t items = count.at(b);
        for (std::size_t j = 0; j < items; ++j) {
            const std::size_t i = first.at(b) + j;
            node_t& n = g.nodes[i];
            const item_t& it = *n.item;
            const bool last = j + 1 == items;

            const bool original_transfer =
                it.type == item_type_t::original &&
                (it.insn->handle_info().branch == branch_type_t::jump ||
                 it.insn->handle_info().branch == branch_type_t::conditional ||
                 it.insn->handle_info().branch == branch_type_t::ret ||
                 it.insn->handle_info().branch == branch_type_t::trap);
            if (original_transfer && !last) {
                g.unknown = true;
                continue;
            }

            const bool emitted_jump = it.type == item_type_t::branch && it.branch == branch_kind_t::jump;
            const bool emitted_cond = it.type == item_type_t::branch && it.branch == branch_kind_t::conditional;
            if (emitted_jump || emitted_cond)
                target_edges(it.target, n);
            if (emitted_jump)
                continue;

            if (!last)
                n.succ.push_back(i + 1);
            else
                terminator_edges(b, n);
        }
    }
    return g;
}

void solve(const graph_t& g, std::vector<std::uint32_t>& before, std::vector<std::uint32_t>& after) {
    const std::size_t n = g.nodes.size();
    before.assign(n, 0);
    after.assign(n, 0);
    bool changed = true;
    while (changed) {
        changed = false;
        for (std::size_t k = n; k-- > 0;) {
            const node_t& node = g.nodes[k];
            std::uint32_t out = node.exit | rsp_bit;
            for (std::size_t s : node.succ)
                out |= before[s];
            const std::uint32_t in = node.use | (out & ~node.def) | rsp_bit;
            if (in != before[k] || out != after[k]) {
                before[k] = in;
                after[k] = out;
                changed = true;
            }
        }
    }
}

void fill_cache(const function_t& fn, liveness_cache_t& cache) {
    cache.before.clear();
    cache.after.clear();
    cache.valid = false;

    const std::vector<basic_block_t*> blocks = fn.handle_blocks();
    const bool unknown_function = fn.handle_has_unresolved_edges() || fn.handle_has_exception_handler();
    graph_t g;
    if (!unknown_function)
        g = build_graph(fn);

    if (unknown_function || g.unknown) {
        for (basic_block_t* b : blocks)
            for (const item_t* it : b->handle_items()) {
                cache.before[it] = all_bits;
                cache.after[it] = all_bits;
            }
    } else {
        std::vector<std::uint32_t> before;
        std::vector<std::uint32_t> after;
        solve(g, before, after);
        for (std::size_t k = 0; k < g.nodes.size(); ++k) {
            cache.before[g.nodes[k].item] = before[k];
            cache.after[g.nodes[k].item] = after[k];
        }
    }
    cache.generation = fn.handle_generation();
    cache.valid = true;
}

std::vector<reg_t> registers_in(std::uint32_t set, bool include_rsp) {
    std::vector<reg_t> out;
    for (std::uint32_t i = 0; i < 16; ++i) {
        if (i == 4 && !include_rsp)
            continue;
        if ((set & (1u << i)) != 0)
            out.push_back(static_cast<reg_t>(i));
    }
    return out;
}

std::uint32_t before_of_instruction(const instruction_t& insn) {
    basic_block_t* block = insn.handle_block();
    if (block == nullptr)
        throw error_t("instruction is not part of a block");
    function_t* fn = insn.handle_function();
    ensure_liveness(*fn);
    for (const item_t* it : block->handle_items())
        if (it->type == item_type_t::original && it->insn == &insn)
            return fn->handle_liveness_cache().before.at(it);
    throw error_t("instruction is not in its block");
}

std::uint32_t entry_live(const basic_block_t& block) {
    const std::vector<item_t*> items = block.handle_items();
    if (items.empty())
        return all_bits;
    ensure_liveness(*block.handle_function());
    return block.handle_function()->handle_liveness_cache().before.at(items.front());
}

reg_t scratch_reg(const basic_block_t& block, std::optional<reg_t> excluded) {
    const std::uint32_t live = entry_live(block);
    for (std::uint32_t r : preference_order) {
        if (excluded && static_cast<std::uint32_t>(*excluded) == r)
            continue;
        if ((live & (1u << r)) == 0)
            return static_cast<reg_t>(r);
    }
    throw error_t("no register is free at the start of the block");
}

}

void ensure_liveness(const function_t& fn) {
    liveness_cache_t& cache = fn.handle_liveness_cache();
    if (cache.valid && cache.generation == fn.handle_generation())
        return;
    fill_cache(fn, cache);
}

}

std::vector<reg_t> instruction_t::handle_dead_registers() const {
    const std::uint32_t live = analysis::before_of_instruction(*this);
    std::vector<reg_t> dead;
    for (reg_t r : analysis::registers_in(~live & 0xFFFFu, false))
        dead.push_back(r);
    return dead;
}

bool instruction_t::handle_flags_live() const {
    return (analysis::before_of_instruction(*this) & (1u << 16)) != 0;
}

std::vector<reg_t> basic_block_t::handle_live_in() const {
    return analysis::registers_in(analysis::entry_live(*this), true);
}

std::vector<reg_t> basic_block_t::handle_live_out() const {
    const std::vector<item_t*> items = handle_items();
    if (items.empty())
        return analysis::registers_in(0xFFFFu, true);
    analysis::ensure_liveness(*handle_function());
    return analysis::registers_in(handle_function()->handle_liveness_cache().after.at(items.back()) & 0xFFFFu, true);
}

reg_t basic_block_t::handle_scratch_reg() const {
    return analysis::scratch_reg(*this, std::nullopt);
}

reg_t basic_block_t::handle_scratch_reg_except(reg_t excluded) const {
    return analysis::scratch_reg(*this, excluded);
}

}
