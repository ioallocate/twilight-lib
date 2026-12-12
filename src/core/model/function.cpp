#include "core/model/function.hpp"

#include <utility>

#include "core/emitter.hpp"
#include "core/errors.hpp"

namespace twilight {

function_t::function_t(image_t* image, std::uint64_t addr, std::uint64_t size, std::string name)
    : image_(image), addr_(addr), size_(size), name_(std::move(name)) {}

basic_block_t* function_t::handle_entry_block() const {
    return blocks_.empty() ? nullptr : blocks_.front().get();
}

std::vector<basic_block_t*> function_t::handle_blocks() const {
    std::vector<basic_block_t*> out;
    out.reserve(blocks_.size());
    for (const auto& b : blocks_)
        out.push_back(b.get());
    return out;
}

std::vector<instruction_t*> function_t::handle_instructions() const {
    std::vector<instruction_t*> out;
    out.reserve(instructions_.size());
    for (const auto& i : instructions_)
        out.push_back(i.get());
    return out;
}

basic_block_t* function_t::handle_add_block() {
    blocks_.push_back(std::make_unique<basic_block_t>(this, generation_));
    return blocks_.back().get();
}

instruction_t* function_t::handle_add_instruction(decoded_t decoded) {
    instructions_.push_back(std::make_unique<instruction_t>(this, std::move(decoded)));
    return instructions_.back().get();
}

item_t* function_t::handle_new_item() {
    items_.push_back(std::make_unique<item_t>());
    return items_.back().get();
}

void function_t::check_editable() const {
    if (skipped_)
        throw error_t("function '" + name_ + "' was skipped during analysis (" + skip_reason_ +
                      "), so it has no blocks to edit");
}

void function_t::handle_mark_skipped(std::string reason) {
    for (auto& b : blocks_)
        retired_blocks_.push_back(std::move(b));
    blocks_.clear();
    for (auto& i : instructions_)
        retired_instructions_.push_back(std::move(i));
    instructions_.clear();
    switch_tables_.clear();
    ++generation_;
    skipped_ = true;
    skip_reason_ = std::move(reason);
}

basic_block_t* function_t::handle_insert_block_after(const basic_block_t* after) {
    check_editable();
    for (std::size_t i = 0; i < blocks_.size(); ++i) {
        if (blocks_[i].get() == after) {
            blocks_.insert(blocks_.begin() + static_cast<std::ptrdiff_t>(i) + 1,
                           std::make_unique<basic_block_t>(this, generation_));
            return blocks_[i + 1].get();
        }
    }
    throw error_t("block is not part of this function");
}

void function_t::handle_replace_body(const std::function<void(emitter_t*)>& emit) {
    check_editable();
    for (auto& b : blocks_)
        retired_blocks_.push_back(std::move(b));
    blocks_.clear();
    for (auto& i : instructions_)
        retired_instructions_.push_back(std::move(i));
    instructions_.clear();
    ++generation_;
    handle_new_block(emit);
}

basic_block_t* function_t::handle_new_block(const std::function<void(emitter_t*)>& emit) {
    check_editable();
    basic_block_t* bb = handle_add_block();
    try {
        emitter_t e(image_, this, bb, 0);
        emit(&e);
    } catch (...) {
        blocks_.pop_back();
        throw;
    }
    const auto mapped = handle_commit();
    return mapped.at(bb);
}

std::map<const basic_block_t*, basic_block_t*> function_t::handle_commit() {
    check_editable();
    struct snapshot_t {
        basic_block_t* old;
        std::vector<item_t*> items;
        terminator_t term;
    };
    std::vector<snapshot_t> snap;
    std::map<const instruction_t*, decoded_t> decoded;
    for (const auto& b : blocks_) {
        snapshot_t s{b.get(), b->handle_items(), *b->handle_terminator()};
        for (const item_t* item : s.items)
            if (item->type == item_type_t::original && decoded.count(item->insn) == 0)
                decoded.emplace(item->insn, item->insn->handle_decoded());
        snap.push_back(std::move(s));
    }

    ++generation_;
    modified_ = true;

    std::map<const basic_block_t*, basic_block_t*> block_map;
    std::vector<std::unique_ptr<basic_block_t>> fresh_blocks;
    for (const snapshot_t& s : snap) {
        fresh_blocks.push_back(std::make_unique<basic_block_t>(this, generation_));
        block_map[s.old] = fresh_blocks.back().get();
    }

    auto mapped = [&](const basic_block_t* old) -> basic_block_t* {
        const auto it = block_map.find(old);
        return it == block_map.end() ? nullptr : it->second;
    };

    std::map<const instruction_t*, instruction_t*> insn_map;
    std::vector<std::unique_ptr<instruction_t>> fresh_insns;
    for (std::size_t i = 0; i < snap.size(); ++i) {
        basic_block_t* nb = fresh_blocks[i].get();
        for (item_t* item : snap[i].items) {
            if (item->type == item_type_t::original) {
                const instruction_t* old = item->insn;
                auto it = insn_map.find(old);
                if (it == insn_map.end()) {
                    fresh_insns.push_back(std::make_unique<instruction_t>(this, decoded.at(old)));
                    it = insn_map.emplace(old, fresh_insns.back().get()).first;
                }
                item->insn = it->second;
                it->second->handle_assign_block(nb);
            }
            nb->handle_append_item(item);
        }
        const terminator_t& o = snap[i].term;
        nb->handle_terminator()->handle_assign(o.handle_type(), o.handle_condition(), mapped(o.handle_taken()),
                                               mapped(o.handle_fallthrough()), mapped(o.handle_target()));
    }

    for (auto& b : blocks_)
        retired_blocks_.push_back(std::move(b));
    for (auto& i : instructions_)
        retired_instructions_.push_back(std::move(i));
    blocks_ = std::move(fresh_blocks);
    instructions_ = std::move(fresh_insns);
    return block_map;
}

}
