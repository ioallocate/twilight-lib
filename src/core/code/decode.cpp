#include "core/code/decode.hpp"

#include <cstddef>
#include <string>
#include <utility>

#include "core/errors.hpp"
#include "core/code/zydis_bridge.hpp"

namespace twilight {

namespace code {

decoded_t decode(std::span<const std::uint8_t> bytes, std::uint64_t address) {
    bridge::raw_decode_t raw{};
    if (!bridge::decode_raw(bytes, address, raw))
        throw decode_error_t("bytes do not decode as x64 at address " + std::to_string(address));

    decoded_t d{};
    d.address = address;
    d.bytes.assign(bytes.begin(), bytes.begin() + static_cast<std::ptrdiff_t>(raw.length));
    d.mnemonic = std::move(raw.mnemonic);
    d.info = std::move(raw.info);
    return d;
}

}

}
