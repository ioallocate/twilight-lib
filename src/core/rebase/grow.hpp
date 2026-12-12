#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

#include "core/model/switch_table.hpp"
#include "core/pe/structs.hpp"

namespace twilight::rebase {

// Where one section went: its old and new RVA and virtual size.
struct section_move_t {
    std::uint64_t old_rva = 0;
    std::uint64_t old_size = 0;
    std::uint64_t new_rva = 0;
    std::uint64_t new_size = 0;
};

// The address map of one grow: the sections in header order, before and after.
struct address_move_t {
    std::vector<section_move_t> sections;
};

// Maps an RVA from before a move to after it. `is_end` maps an exclusive end, such as the end of a
// function: the end of a section maps to the end of that section after the move.
std::uint64_t map_rva(const address_move_t& move, std::uint64_t rva, bool is_end = false);

// Grows section `index` to `new_size` bytes of virtual data and returns the new file.
//
// Zeros are inserted after the section's raw data, which is where its raw data grows. Sections that
// follow it move by the change in their aligned start, and by the change in raw pointer. Every table that
// holds an RVA or a file offset is rewritten: the section table, the data directories, the entry point,
// the export, import (including thunks), delay import and resource tables, the exception table and the
// unwind entries it points to, the debug directory, and the base relocation table. Every absolute address
// in the relocation table is updated, the displacements of RIP-relative operands and relative branches in
// code are updated, and the entries of the jump tables in `tables` are rebased.
//
// Throws error_t, and returns nothing, when the file cannot be rebased safely: exception handlers,
// delay imports with absolute addresses, managed code, a relocation table that would grow, or a short
// branch that no longer reaches its target.
std::vector<std::uint8_t> grow_section(std::span<const std::uint8_t> file, const pe::file_t& headers,
                                       std::size_t index, std::uint64_t new_size,
                                       const std::vector<switch_table_t>& tables, address_move_t& move);

}
