#pragma once

#include <cstdint>
#include <vector>

namespace twilight {

class image_t;

std::vector<std::uint8_t> build_output(const image_t& image);

}
