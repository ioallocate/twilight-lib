#pragma once

#include <cstdint>
#include <span>
#include <vector>

#include "hash/check.hpp"
#include "hash/hash.hpp"

namespace twilight {

hash::runner_fn native_runner(const hash::hash_impl_t& impl);

void verify_hash(const hash::hash_impl_t& impl);

}
