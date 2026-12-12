#pragma once

#include "core/image.hpp"

namespace twilight::analysis {

// Builds the blocks, instructions and branches of fn from its bytes. It does not throw for bad code:
// a function that cannot be analysed is marked skipped (handle_is_skipped) and keeps no blocks.
// A function that is already skipped is left as it is.
void build_blocks(const image_t& image, function_t& fn);

}
