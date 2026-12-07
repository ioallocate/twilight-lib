#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>

#include "core/pe/enums.hpp"
#include "core/pe/structs.hpp"

namespace twilight::pe {

std::optional<data_directory_t> find_directory(const file_t& f, directory_type_t type);

std::uint64_t virtual_span(const section_header_t& section) noexcept;

const section_header_t* section_for_rva(const file_t& f, std::uint32_t rva) noexcept;

std::optional<std::size_t> rva_to_offset(const file_t& f, std::uint32_t rva);

}
