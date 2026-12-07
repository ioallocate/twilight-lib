#include "hash/check.hpp"

#include <string>

#include "utils/hex.hpp"

namespace twilight::hash {

namespace {

std::string name_of(hash_kind_t kind) {
    switch (kind) {
    case hash_kind_t::crc32: return "crc32";
    case hash_kind_t::fnv1a: return "fnv1a";
    case hash_kind_t::blake3: return "blake3";
    case hash_kind_t::custom: return "custom";
    }
    return "unknown";
}

template <typename Produce>
void check_vectors(const hash_impl_t& impl, const char* half, Produce produce) {
    for (const test_vector_t& v : impl.vectors) {
        const std::vector<std::uint8_t> got = produce(v.input);
        const std::string where = name_of(impl.spec.kind) + " " + half + " half, input of " +
                                  std::to_string(v.input.size()) + " bytes";
        if (got.size() != impl.spec.output_size)
            throw spec_error_t(where + " produced " + std::to_string(got.size()) + " bytes, expected " +
                               std::to_string(impl.spec.output_size));
        if (got != v.expected)
            throw spec_error_t(where + " gives " + utils::to_hex(got) + ", expected " +
                               utils::to_hex(v.expected));
    }
}

}

void check_host(const hash_impl_t& impl) {
    check_vectors(impl, "host", [&](std::span<const std::uint8_t> input) { return impl.host(input); });
}

void check_emitted(const hash_impl_t& impl, const runner_fn& run) {
    check_vectors(impl, "emitted", [&](std::span<const std::uint8_t> input) { return run(input); });
}

}
