#pragma once

#include <cstdint>

namespace twilight {

enum class condition_t : std::uint8_t {
    o, no, b, ae, e, ne, be, a, s, ns, p, np, l, ge, le, g,
};

}
