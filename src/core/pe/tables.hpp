#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

#include "core/pe/structs.hpp"

namespace twilight::pe {

struct import_entry_t {
    std::string module;
    std::string name;
    std::uint16_t ordinal = 0;
    bool by_ordinal = false;
    std::uint32_t iat_rva = 0;
};

struct export_entry_t {
    std::string name;
    std::uint16_t ordinal = 0;
    std::uint32_t rva = 0;
};

std::vector<runtime_function_t> read_runtime_functions(const file_t& f, std::span<const std::uint8_t> bytes);

std::uint8_t read_unwind_flags(const file_t& f, std::span<const std::uint8_t> bytes, const runtime_function_t& rf);

std::vector<import_entry_t> read_imports(const file_t& f, std::span<const std::uint8_t> bytes);

std::vector<export_entry_t> read_exports(const file_t& f, std::span<const std::uint8_t> bytes);

}
