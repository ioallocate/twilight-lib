#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <vector>

#include "core/layout/item.hpp"
#include "core/model/instruction.hpp"
#include "core/model/terminator.hpp"

namespace twilight {

class emitter_t;
class function_t;

class basic_block_t {
public:
    basic_block_t(function_t* function, std::uint64_t generation);

    function_t* handle_function() const noexcept { return function_; }
    std::uint64_t handle_addr() const;
    std::vector<instruction_t*> handle_instructions() const;
    std::vector<item_t*> handle_items() const;
    terminator_t* handle_terminator();
    const terminator_t* handle_terminator() const;
    std::vector<basic_block_t*> handle_successors() const;
    std::vector<reg_t> handle_live_in() const;
    std::vector<reg_t> handle_live_out() const;
    reg_t handle_scratch_reg() const;
    reg_t handle_scratch_reg_except(reg_t excluded) const;

    void handle_append(instruction_t* instruction);
    void handle_append_item(item_t* item);
    void handle_insert_item(std::size_t index, item_t* item);

    void handle_insert_front(const std::function<void(emitter_t*)>& emit);
    void handle_insert_back(const std::function<void(emitter_t*)>& emit);
    void handle_append(const std::function<void(emitter_t*)>& emit);
    void handle_insert_before(instruction_t* at, const std::function<void(emitter_t*)>& emit);
    void handle_insert_after(instruction_t* at, const std::function<void(emitter_t*)>& emit);
    void handle_replace(instruction_t* at, const std::function<void(emitter_t*)>& emit);
    void handle_remove(instruction_t* at);
    void handle_replace_terminator(const std::function<void(emitter_t*)>& emit);
    basic_block_t* handle_split_before(instruction_t* at);

private:
    void check_valid() const;
    std::size_t index_of(const instruction_t* at) const;
    void insert_at(std::size_t index, const std::function<void(emitter_t*)>& emit);
    void replace_at(std::size_t index, const std::function<void(emitter_t*)>& emit);

    function_t* function_;
    std::uint64_t generation_;
    std::vector<item_t*> items_;
    terminator_t terminator_;
};

}
