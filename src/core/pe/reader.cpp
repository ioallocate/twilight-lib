#include "core/pe/reader.hpp"

#include <algorithm>
#include <cstddef>

#include "core/pe/enums.hpp"
#include "core/pe/offsets.hpp"
#include "core/pe/parse_error.hpp"
#include "utils/bytes.hpp"
#include "utils/endian.hpp"

namespace twilight::pe {

namespace {

using bytes_t = std::span<const std::uint8_t>;
namespace ofs = offsets;

[[noreturn]] void fail(parse_error_type_t type, std::size_t offset, const char* message) {
    throw parse_error_t(type, offset, message);
}

void require(bytes_t bytes, std::size_t offset, std::size_t length, const char* message) {
    if (!utils::range_fits(offset, length, bytes.size()))
        fail(parse_error_type_t::truncated, offset, message);
}

void read_optional_header(bytes_t b, std::size_t o, optional_header_t& h) {
    h.magic = utils::read_le16(b, o + ofs::optional_header::magic);
    h.major_linker_version = b[o + ofs::optional_header::major_linker_version];
    h.minor_linker_version = b[o + ofs::optional_header::minor_linker_version];
    h.size_of_code = utils::read_le32(b, o + ofs::optional_header::size_of_code);
    h.size_of_initialized_data = utils::read_le32(b, o + ofs::optional_header::size_of_initialized_data);
    h.size_of_uninitialized_data = utils::read_le32(b, o + ofs::optional_header::size_of_uninitialized_data);
    h.address_of_entry_point = utils::read_le32(b, o + ofs::optional_header::address_of_entry_point);
    h.base_of_code = utils::read_le32(b, o + ofs::optional_header::base_of_code);
    h.image_base = utils::read_le64(b, o + ofs::optional_header::image_base);
    h.section_alignment = utils::read_le32(b, o + ofs::optional_header::section_alignment);
    h.file_alignment = utils::read_le32(b, o + ofs::optional_header::file_alignment);
    h.major_operating_system_version = utils::read_le16(b, o + ofs::optional_header::major_operating_system_version);
    h.minor_operating_system_version = utils::read_le16(b, o + ofs::optional_header::minor_operating_system_version);
    h.major_image_version = utils::read_le16(b, o + ofs::optional_header::major_image_version);
    h.minor_image_version = utils::read_le16(b, o + ofs::optional_header::minor_image_version);
    h.major_subsystem_version = utils::read_le16(b, o + ofs::optional_header::major_subsystem_version);
    h.minor_subsystem_version = utils::read_le16(b, o + ofs::optional_header::minor_subsystem_version);
    h.win32_version_value = utils::read_le32(b, o + ofs::optional_header::win32_version_value);
    h.size_of_image = utils::read_le32(b, o + ofs::optional_header::size_of_image);
    h.size_of_headers = utils::read_le32(b, o + ofs::optional_header::size_of_headers);
    h.check_sum = utils::read_le32(b, o + ofs::optional_header::check_sum);
    h.subsystem = utils::read_le16(b, o + ofs::optional_header::subsystem);
    h.dll_characteristics = utils::read_le16(b, o + ofs::optional_header::dll_characteristics);
    h.size_of_stack_reserve = utils::read_le64(b, o + ofs::optional_header::size_of_stack_reserve);
    h.size_of_stack_commit = utils::read_le64(b, o + ofs::optional_header::size_of_stack_commit);
    h.size_of_heap_reserve = utils::read_le64(b, o + ofs::optional_header::size_of_heap_reserve);
    h.size_of_heap_commit = utils::read_le64(b, o + ofs::optional_header::size_of_heap_commit);
    h.loader_flags = utils::read_le32(b, o + ofs::optional_header::loader_flags);
    h.number_of_rva_and_sizes = utils::read_le32(b, o + ofs::optional_header::number_of_rva_and_sizes);
}

section_header_t read_section_header(bytes_t b, std::size_t o) {
    section_header_t s{};
    for (std::size_t i = 0; i < s.name.size(); ++i)
        s.name[i] = static_cast<char>(b[o + ofs::section_header::name + i]);
    s.virtual_size = utils::read_le32(b, o + ofs::section_header::virtual_size);
    s.virtual_address = utils::read_le32(b, o + ofs::section_header::virtual_address);
    s.size_of_raw_data = utils::read_le32(b, o + ofs::section_header::size_of_raw_data);
    s.pointer_to_raw_data = utils::read_le32(b, o + ofs::section_header::pointer_to_raw_data);
    s.pointer_to_relocations = utils::read_le32(b, o + ofs::section_header::pointer_to_relocations);
    s.pointer_to_linenumbers = utils::read_le32(b, o + ofs::section_header::pointer_to_linenumbers);
    s.number_of_relocations = utils::read_le16(b, o + ofs::section_header::number_of_relocations);
    s.number_of_linenumbers = utils::read_le16(b, o + ofs::section_header::number_of_linenumbers);
    s.characteristics = utils::read_le32(b, o + ofs::section_header::characteristics);
    return s;
}

}

file_t read_headers(bytes_t bytes) {
    file_t f{};

    if (bytes.size() < 2)
        fail(parse_error_type_t::truncated, 0, "file is too short for a DOS header");
    if (utils::read_le16(bytes, 0) != dos_magic)
        fail(parse_error_type_t::not_a_pe, 0, "missing MZ signature");
    require(bytes, 0, dos_header_size, "DOS header is truncated");

    f.dos.e_magic = dos_magic;
    f.dos.e_lfanew = utils::read_le32(bytes, ofs::e_lfanew);

    const std::size_t nt = f.dos.e_lfanew;
    require(bytes, nt, 4, "PE signature is out of range");
    if (utils::read_le32(bytes, nt) != nt_signature)
        fail(parse_error_type_t::not_a_pe, nt, "missing PE signature");
    f.nt_offset = nt;

    const std::size_t fh = nt + 4;
    require(bytes, fh, file_header_size, "file header is truncated");
    f.file.machine = utils::read_le16(bytes, fh + ofs::file_header::machine);
    f.file.number_of_sections = utils::read_le16(bytes, fh + ofs::file_header::number_of_sections);
    f.file.time_date_stamp = utils::read_le32(bytes, fh + ofs::file_header::time_date_stamp);
    f.file.pointer_to_symbol_table = utils::read_le32(bytes, fh + ofs::file_header::pointer_to_symbol_table);
    f.file.number_of_symbols = utils::read_le32(bytes, fh + ofs::file_header::number_of_symbols);
    f.file.size_of_optional_header = utils::read_le16(bytes, fh + ofs::file_header::size_of_optional_header);
    f.file.characteristics = utils::read_le16(bytes, fh + ofs::file_header::characteristics);
    if (f.file.machine != machine_x64)
        fail(parse_error_type_t::unsupported_machine, fh, "machine is not x64");

    const std::size_t opt = fh + file_header_size;
    require(bytes, opt, 2, "optional header is truncated");
    if (utils::read_le16(bytes, opt + ofs::optional_header::magic) != magic_pe32_plus)
        fail(parse_error_type_t::not_pe32_plus, opt, "optional header is not PE32+");
    if (f.file.size_of_optional_header < optional_header_fixed_size)
        fail(parse_error_type_t::truncated, opt, "optional header is smaller than PE32+ requires");
    require(bytes, opt, f.file.size_of_optional_header, "optional header is truncated");
    read_optional_header(bytes, opt, f.optional);

    const std::size_t dir_count =
        std::min<std::size_t>(f.optional.number_of_rva_and_sizes, data_directory_count);
    if (dir_count * data_directory_size > f.file.size_of_optional_header - ofs::optional_header::directories)
        fail(parse_error_type_t::truncated, opt + ofs::optional_header::directories,
             "data directories extend past the optional header");
    for (std::size_t i = 0; i < dir_count; ++i) {
        const std::size_t o = opt + ofs::optional_header::directories + i * data_directory_size;
        f.directories[i].virtual_address = utils::read_le32(bytes, o);
        f.directories[i].size = utils::read_le32(bytes, o + 4);
    }

    const std::size_t table = opt + f.file.size_of_optional_header;
    const std::size_t section_count = f.file.number_of_sections;
    require(bytes, table, section_count * section_header_size, "section table is truncated");
    f.sections.reserve(section_count);
    for (std::size_t i = 0; i < section_count; ++i)
        f.sections.push_back(read_section_header(bytes, table + i * section_header_size));

    return f;
}

}
