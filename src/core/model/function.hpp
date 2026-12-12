#pragma once

#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "core/code/decode.hpp"
#include "core/layout/item.hpp"
#include "core/model/basic_block.hpp"
#include "core/model/instruction.hpp"
#include "core/model/switch_table.hpp"
#include "core/unwind/frame.hpp"

namespace twilight {

class emitter_t;
class image_t;

struct liveness_cache_t {
    bool valid = false;
    std::uint64_t generation = 0;
    std::map<const item_t*, std::uint32_t> before;
    std::map<const item_t*, std::uint32_t> after;
};

class function_t {
public:
    function_t(image_t* image, std::uint64_t addr, std::uint64_t size, std::string name);

    image_t* handle_image() const noexcept { return image_; }
    std::uint64_t handle_addr() const noexcept { return addr_; }
    std::uint64_t handle_size() const noexcept { return size_; }
    std::string_view handle_name() const noexcept { return name_; }
    std::uint64_t handle_generation() const noexcept { return generation_; }
    basic_block_t* handle_entry_block() const;
    std::vector<basic_block_t*> handle_blocks() const;
    std::vector<instruction_t*> handle_instructions() const;
    bool handle_has_unresolved_edges() const noexcept { return unresolved_; }
    bool handle_has_exception_handler() const noexcept { return exception_handler_; }
    void handle_mark_exception_handler() noexcept { exception_handler_ = true; }
    liveness_cache_t& handle_liveness_cache() const noexcept { return liveness_; }
    bool handle_is_new() const noexcept { return new_; }
    bool handle_is_modified() const noexcept { return modified_; }
    void handle_mark_new() noexcept { new_ = true; }
    std::optional<frame_t> handle_frame() const { return frame_; }
    void handle_set_frame(frame_t frame) { frame_ = std::move(frame); }

    basic_block_t* handle_add_block();
    instruction_t* handle_add_instruction(decoded_t decoded);
    item_t* handle_new_item();
    void handle_mark_unresolved() noexcept { unresolved_ = true; }

    // A function whose code cannot be analysed is skipped: it keeps no blocks or instructions,
    // and the reason is recorded. The disassembler skips such a function and loads the rest.
    // Jump tables that analysis found in this function's code. They are rebased when the image grows.
    const std::vector<switch_table_t>& handle_switch_tables() const noexcept { return switch_tables_; }
    void handle_add_switch_table(switch_table_t table) { switch_tables_.push_back(table); }
    bool handle_is_skipped() const noexcept { return skipped_; }
    std::string_view handle_skip_reason() const noexcept { return skip_reason_; }
    void handle_mark_skipped(std::string reason);

    basic_block_t* handle_new_block(const std::function<void(emitter_t*)>& emit);
    void handle_replace_body(const std::function<void(emitter_t*)>& emit);
    basic_block_t* handle_insert_block_after(const basic_block_t* after);
    std::map<const basic_block_t*, basic_block_t*> handle_commit();

private:
    image_t* image_;
    std::uint64_t addr_;
    std::uint64_t size_;
    std::string name_;
    std::uint64_t generation_ = 1;
    bool unresolved_ = false;
    bool exception_handler_ = false;
    bool new_ = false;
    bool modified_ = false;
    std::optional<frame_t> frame_;
    bool skipped_ = false;
    std::string skip_reason_;
    std::vector<switch_table_t> switch_tables_;
    void check_editable() const;
    mutable liveness_cache_t liveness_;
    std::vector<std::unique_ptr<basic_block_t>> blocks_;
    std::vector<std::unique_ptr<instruction_t>> instructions_;
    std::vector<std::unique_ptr<item_t>> items_;
    std::vector<std::unique_ptr<basic_block_t>> retired_blocks_;
    std::vector<std::unique_ptr<instruction_t>> retired_instructions_;
};

}
