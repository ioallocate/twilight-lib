#pragma once

#include <cstdint>
#include <functional>
#include <span>
#include <vector>

#include "hash/hash.hpp"

namespace twilight::hash {

using runner_fn = std::function<std::vector<std::uint8_t>(std::span<const std::uint8_t>)>;

void check_host(const hash_impl_t& impl);

void check_emitted(const hash_impl_t& impl, const runner_fn& run);

}
