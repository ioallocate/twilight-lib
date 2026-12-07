#include "core/pe/validate.hpp"

#include <algorithm>
#include <cstdint>

#include "core/pe/directories.hpp"
#include "core/pe/enums.hpp"
#include "core/pe/offsets.hpp"
#include "core/pe/parse_error.hpp"
#include "utils/bytes.hpp"

namespace twilight::pe {

namespace {

namespace ofs = offsets;

inline constexpr std::uint32_t min_file_alignment = 512;
inline constexpr std::uint32_t max_file_alignment = 65536;

[[noreturn]] void fail(parse_error_type_t type, std::size_t offset, const char* message) {
    throw parse_error_t(type, offset, message);
}

}

void validate_file(const file_t& f, std::size_t file_size) {
    const std::size_t opt = f.nt_offset + 4 + file_header_size;
    const std::size_t table = opt + f.file.size_of_optional_header;
    const optional_header_t& o = f.optional;

    if (o.file_alignment < min_file_alignment || o.file_alignment > max_file_alignment ||
        !utils::is_power_of_two(o.file_alignment))
        fail(parse_error_type_t::bad_section, opt + ofs::optional_header::file_alignment,
             "file alignment must be a power of two from 512 to 65536");

    if (!utils::is_power_of_two(o.section_alignment) || o.section_alignment < o.file_alignment)
        fail(parse_error_type_t::bad_section, opt + ofs::optional_header::section_alignment,
             "section alignment must be a power of two and at least the file alignment");

    if (o.size_of_headers > file_size)
        fail(parse_error_type_t::truncated, opt + ofs::optional_header::size_of_headers,
             "SizeOfHeaders extends past the end of the file");

    for (std::size_t i = 0; i < f.sections.size(); ++i) {
        const section_header_t& s = f.sections[i];
        if (s.size_of_raw_data != 0 && !utils::range_fits(s.pointer_to_raw_data, s.size_of_raw_data, file_size))
            fail(parse_error_type_t::bad_section, table + i * section_header_size,
                 "section raw data extends past the end of the file");
    }

    const std::size_t dir_count = std::min<std::size_t>(o.number_of_rva_and_sizes, data_directory_count);
    const auto security = static_cast<std::size_t>(directory_type_t::security);
    for (std::size_t i = 0; i < dir_count; ++i) {
        const data_directory_t& d = f.directories[i];
        if (d.size == 0)
            continue;

        const std::size_t entry = opt + ofs::optional_header::directories + i * data_directory_size;

        if (i == security) {
            if (!utils::range_fits(d.virtual_address, d.size, file_size))
                fail(parse_error_type_t::bad_directory, entry, "security directory extends past the end of the file");
            continue;
        }

        const section_header_t* s = section_for_rva(f, d.virtual_address);
        if (s == nullptr)
            fail(parse_error_type_t::bad_directory, entry, "directory address is outside every section");

        const std::uint64_t end = static_cast<std::uint64_t>(d.virtual_address) + d.size;
        if (end > static_cast<std::uint64_t>(s->virtual_address) + virtual_span(*s))
            fail(parse_error_type_t::bad_directory, entry, "directory extends past its section");
    }
}

}
