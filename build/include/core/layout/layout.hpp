#pragma once

#include <cstddef>
#include <cstdint>
#include <map>
#include <set>
#include <vector>

#include "core/code/conditions.hpp"
#include "core/layout/item.hpp"
#include "core/layout/label.hpp"
#include "core/layout/types.hpp"

namespace twilight {

class basic_block_t;
class function_t;
class instruction_t;

struct relocation_t {
    std::uint64_t address;
    bool wide;
};

class layout_t {
public:
    layout_t(const std::vector<function_t*>& functions, std::uint64_t base);

    std::uint64_t handle_base() const noexcept { return base_; }
    std::uint64_t handle_end() const noexcept { return end_; }
    std::uint64_t handle_addr(const function_t* fn) const;
    std::uint64_t handle_end(const function_t* fn) const;
    std::uint64_t handle_addr(const basic_block_t* bb) const;
    std::uint64_t handle_addr(const label_t* label) const;
    std::size_t handle_size_of(const instruction_t* insn) const;
    branch_size_t handle_branch_size(const instruction_t* insn) const;
    const std::vector<std::uint8_t>& handle_bytes() const noexcept { return bytes_; }
    const std::vector<relocation_t>& handle_relocations() const noexcept { return relocations_; }

private:
    enum class role_t : std::uint8_t { marker, fixed, branch, rip };

    struct placed_t {
        role_t role = role_t::fixed;
        const item_t* item = nullptr;
        const instruction_t* insn = nullptr;
        std::vector<std::uint8_t> bytes;
        std::size_t disp_offset = 0;
        target_t target;
        branch_kind_t kind = branch_kind_t::jump;
        condition_t condition = condition_t::o;
        branch_size_t size_policy = branch_size_t::auto_;
        branch_size_t form = branch_size_t::near_;
        std::uint64_t addr = 0;
        std::uint64_t size = 0;
    };

    void gather(const std::vector<function_t*>& functions);
    void add_item(const item_t& item);
    std::uint64_t resolve(const target_t& target, bool code_reference) const;
    void assign_addresses();
    void relax();
    void encode();

    std::uint64_t base_;
    std::uint64_t end_;
    std::vector<placed_t> placed_;
    std::set<std::size_t> aligned_;
    std::map<const function_t*, std::size_t> function_index_;
    std::map<const function_t*, std::size_t> function_end_;
    std::map<const basic_block_t*, std::size_t> block_index_;
    std::map<const label_t*, std::size_t> label_index_;
    std::map<const instruction_t*, std::size_t> insn_index_;
    std::map<std::uint64_t, std::size_t> original_index_;
    std::vector<std::uint8_t> bytes_;
    std::vector<relocation_t> relocations_;
};

}
