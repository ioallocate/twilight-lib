#pragma once

#include <cstdint>

namespace twilight {

enum class api_t : std::uint32_t {
    exit_process,
    virtual_protect,
    nt_open_process,
    nt_query_information_process,
};

}
