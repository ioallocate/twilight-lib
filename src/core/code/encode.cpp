#include "core/code/encode.hpp"

#include <string>
#include <utility>

#include "core/errors.hpp"
#include "core/code/zydis_bridge.hpp"

namespace twilight {

namespace code {

encoded_insn_t encode_decoded(const decoded_t& insn) {
    std::vector<std::uint8_t> bytes = bridge::reencode(insn.bytes, insn.address);
    if (bytes.empty())
        throw error_t("cannot re-encode instruction at address " + std::to_string(insn.address));

    encoded_insn_t out{};
    out.bytes = std::move(bytes);
    return out;
}

}

}
