#pragma once

#include <cstdint>
#include <string_view>
#include <vector>

#include "core/model/import.hpp"
#include "core/runtime/api_types.hpp"

namespace twilight {

struct api_info_t {
    std::string_view module;
    std::string_view name;
};

api_info_t api_info(api_t api);

std::uint64_t api_slot_address(const std::vector<import_t*>& imports, api_t api);

}
