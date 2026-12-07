#pragma once

#include <cstdint>
#include <span>

#include "core/pe/structs.hpp"

namespace twilight::pe {

file_t read_headers(std::span<const std::uint8_t> bytes);

}
