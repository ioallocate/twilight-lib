#include "core/pe/directories.hpp"

#include <algorithm>

namespace twilight::pe {

std::optional<data_directory_t> find_directory(const file_t& f, directory_type_t type) {
    const auto index = static_cast<std::size_t>(type);
    const auto count = std::min<std::size_t>(f.optional.number_of_rva_and_sizes, data_directory_count);
    if (index >= count)
        return std::nullopt;

    const data_directory_t& entry = f.directories[index];
    if (entry.virtual_address == 0 && entry.size == 0)
        return std::nullopt;
    return entry;
}

std::uint64_t virtual_span(const section_header_t& section) noexcept {
    return section.virtual_size != 0 ? section.virtual_size : section.size_of_raw_data;
}

const section_header_t* section_for_rva(const file_t& f, std::uint32_t rva) noexcept {
    for (const section_header_t& s : f.sections) {
        const std::uint64_t start = s.virtual_address;
        if (rva >= start && static_cast<std::uint64_t>(rva) < start + virtual_span(s))
            return &s;
    }
    return nullptr;
}

std::optional<std::size_t> rva_to_offset(const file_t& f, std::uint32_t rva) {
    const section_header_t* s = section_for_rva(f, rva);
    if (s == nullptr)
        return std::nullopt;

    const std::uint64_t within = static_cast<std::uint64_t>(rva) - s->virtual_address;
    if (within >= s->size_of_raw_data)
        return std::nullopt;
    return static_cast<std::size_t>(s->pointer_to_raw_data + within);
}

}
