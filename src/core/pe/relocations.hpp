#pragma once

#include <cstdint>
#include <map>
#include <span>
#include <utility>
#include <vector>

#include "core/pe/structs.hpp"

namespace twilight::pe {

// The base relocation sites of a file: the RVA of each site, and whether it is 64-bit.
std::vector<std::pair<std::uint32_t, bool>> read_relocations(const file_t& f, std::span<const std::uint8_t> file);

// Builds a base relocation table for the given sites: RVA to 64-bit flag.
std::vector<std::uint8_t> build_relocation_table(const std::map<std::uint32_t, bool>& sites);

}
