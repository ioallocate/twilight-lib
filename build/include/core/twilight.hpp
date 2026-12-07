#pragma once

#include "core/disassembler.hpp"
#include "core/errors.hpp"
#include "core/image.hpp"

#if defined(_MSC_VER)
#ifdef _DEBUG
#pragma comment(lib, "twilight_debug.lib")
#else
#pragma comment(lib, "twilight.lib")
#endif
#endif

namespace twilight {

inline constexpr const char* version() noexcept { return "0.0.0"; }
inline constexpr const char* author() noexcept { return "@ioallocate"; }
inline constexpr const char* credit_and_love() noexcept { return "Love to @pity @crim"; }

}
