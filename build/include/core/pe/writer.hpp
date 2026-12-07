#pragma once

#include <cstdint>
#include <span>
#include <vector>

#include "core/pe/structs.hpp"

namespace twilight::pe {

std::vector<std::uint8_t> write_image(const file_t& f, std::span<const std::uint8_t> original);

void write_headers_in_place(const file_t& f, std::span<std::uint8_t> image);

}
