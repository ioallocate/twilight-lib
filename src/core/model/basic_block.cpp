#include "core/model/basic_block.hpp"

#include <cstddef>
#include <utility>

#include "core/emitter.hpp"
#include "core/errors.hpp"
#include "core/model/function.hpp"

namespace twilight {

basic_block_t::basic_block_t(function_t* function, std::uint64_t generation)
    : function_(function), generation_(generation) {}

void basic_block_t::check_valid() const {
    if (generation_ != function_->handle_generation())
        throw stale_handle_error_t("basic block handle is stale: its function was changed");
}

std::uint64_t basic_block_t::handle_addr() const {
    check_valid();
    for (const item_t* item : items_)
        if (item->type == item_type_t::original)
            return item->insn->handle_addr();
    return 0;
}

std::vector<instruction_t*> basic_block_t::handle_instructions() const {
    check_valid();
    std::vector<instruction_t*> out;
    for (const item_t* item : items_)
        if (item->type == item_type_t::original)
            out.push_back(item->insn);
    return out;
}

std::vector<item_t*> basic_block_t::handle_items() const {
    check_valid();
    return items_;
}

terminator_t* basic_block_t::handle_terminator() {
    check_valid();
    return &terminator_;
}

const terminator_t* basic_block_t::handle_terminator() const {
    check_valid();
    return &terminator_;
}

std::vector<basic_block_t*> basic_block_t::handle_successors() const {
    check_valid();
    std::vector<basic_block_t*> out;
    for (basic_block_t* b : {terminator_.handle_taken(), terminator_.handle_fallthrough(), terminator_.handle_target()})
        if (b != nullptr)
            out.push_back(b);
    return out;
}

void basic_block_t::handle_append(instruction_t* instruction) {
    check_valid();
    item_t* item = function_->handle_new_item();
    item->type = item_type_t::original;
    item->insn = instruction;
    items_.push_back(item);
    instruction->handle_assign_block(this);
}

void basic_block_t::handle_append_item(item_t* item) {
    check_valid();
    items_.push_back(item);
}

void basic_block_t::handle_insert_item(std::size_t index, item_t* item) {
    check_valid();
    const auto at = items_.begin() + static_cast<std::ptrdiff_t>(std::min(index, items_.size()));
    items_.insert(at, item);
}

std::size_t basic_block_t::index_of(const instruction_t* at) const {
    for (std::size_t i = 0; i < items_.size(); ++i)
        if (items_[i]->type == item_type_t::original && items_[i]->insn == at)
            return i;
    throw error_t("instruction is not in this block");
}

void basic_block_t::insert_at(std::size_t index, const std::function<void(emitter_t*)>& emit) {
    check_valid();
    const std::vector<item_t*> saved = items_;
    try {
        emitter_t e(function_->handle_image(), function_, this, index);
        emit(&e);
    } catch (...) {
        items_ = saved;
        throw;
    }
    function_->handle_commit();
}

void basic_block_t::replace_at(std::size_t index, const std::function<void(emitter_t*)>& emit) {
    check_valid();
    const std::vector<item_t*> saved = items_;
    try {
        emitter_t e(function_->handle_image(), function_, this, index);
        emit(&e);
        const std::size_t inserted = items_.size() - saved.size();
        items_.erase(items_.begin() + static_cast<std::ptrdiff_t>(index + inserted));
    } catch (...) {
        items_ = saved;
        throw;
    }
    function_->handle_commit();
}

void basic_block_t::handle_insert_front(const std::function<void(emitter_t*)>& emit) {
    insert_at(0, emit);
}

void basic_block_t::handle_insert_back(const std::function<void(emitter_t*)>& emit) {
    check_valid();
    insert_at(items_.size(), emit);
}

void basic_block_t::handle_append(const std::function<void(emitter_t*)>& emit) {
    handle_insert_back(emit);
}

void basic_block_t::handle_insert_before(instruction_t* at, const std::function<void(emitter_t*)>& emit) {
    check_valid();
    insert_at(index_of(at), emit);
}

void basic_block_t::handle_insert_after(instruction_t* at, const std::function<void(emitter_t*)>& emit) {
    check_valid();
    insert_at(index_of(at) + 1, emit);
}

void basic_block_t::handle_replace(instruction_t* at, const std::function<void(emitter_t*)>& emit) {
    check_valid();
    replace_at(index_of(at), emit);
}

void basic_block_t::handle_remove(instruction_t* at) {
    check_valid();
    const std::size_t index = index_of(at);
    items_.erase(items_.begin() + static_cast<std::ptrdiff_t>(index));
    function_->handle_commit();
}

void basic_block_t::handle_replace_terminator(const std::function<void(emitter_t*)>& emit) {
    check_valid();
    for (std::size_t i = items_.size(); i-- > 0;) {
        if (items_[i]->type == item_type_t::original) {
            replace_at(i, emit);
            return;
        }
    }
    throw error_t("block has no instruction to replace");
}

basic_block_t* basic_block_t::handle_split_before(instruction_t* at) {
    check_valid();
    const std::size_t index = index_of(at);
    basic_block_t* tail = function_->handle_insert_block_after(this);
    for (std::size_t i = index; i < items_.size(); ++i)
        tail->handle_append_item(items_[i]);
    items_.resize(index);
    *tail->handle_terminator() = terminator_;
    terminator_.handle_assign(terminator_type_t::fallthrough, condition_t::o, nullptr, tail, nullptr);
    const auto mapped = function_->handle_commit();
    return mapped.at(tail);
}

}
