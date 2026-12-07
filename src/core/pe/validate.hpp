#pragma once

#include <cstddef>

#include "core/pe/structs.hpp"

namespace twilight::pe {

void validate_file(const file_t& f, std::size_t file_size);

}
