#pragma once

#include <functional>
#include <string>

#include "core/runtime/feature_types.hpp"

namespace twilight {

class emitter_t;
class function_t;

struct feature_slot_t {
    std::string name;
    std::function<void(emitter_t*)> implementation;
    function_t* routine = nullptr;
};

}
