#pragma once

#include <cstdint>
#include <span>
#include <vector>

#include "core/model/resource.hpp"
#include "core/pe/structs.hpp"

namespace twilight::pe {

std::vector<resource_t> read_resources(const file_t& f, std::span<const std::uint8_t> file);

std::vector<std::uint8_t> write_resources(std::span<const resource_t> items, std::uint32_t base_rva);

}
