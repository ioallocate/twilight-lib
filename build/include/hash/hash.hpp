#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <span>
#include <vector>

#include "core/errors.hpp"

namespace twilight {

class emitter_t;
enum class reg_t : std::uint8_t;

}

namespace twilight::hash {

enum class hash_kind_t : std::uint8_t { crc32, fnv1a, blake3, custom };

struct test_vector_t {
    std::vector<std::uint8_t> input;
    std::vector<std::uint8_t> expected;
};

struct hash_spec_t {
    hash_kind_t kind;
    std::size_t output_size;
};

using host_fn = std::function<std::vector<std::uint8_t>(std::span<const std::uint8_t>)>;

using emit_fn = std::function<void(emitter_t*, reg_t data, reg_t length, reg_t out)>;

struct hash_impl_t {
    hash_spec_t spec;
    host_fn host;
    emit_fn emit;
    std::vector<test_vector_t> vectors;
};

class spec_error_t : public error_t {
public:
    using error_t::error_t;
};

hash_impl_t initialize_crc32();
hash_impl_t initialize_fnv1a();
hash_impl_t initialize_blake3();

}
