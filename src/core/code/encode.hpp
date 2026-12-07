#pragma once

#include <cstdint>
#include <vector>

#include "core/code/decode.hpp"
#include "core/code/fixup_types.hpp"

namespace twilight {

struct encoded_insn_t {
    std::vector<std::uint8_t> bytes;
    std::vector<fixup_site_t> sites;
};

namespace code {

encoded_insn_t encode_decoded(const decoded_t& insn);

}

}
