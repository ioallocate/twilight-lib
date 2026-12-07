#include "core/pe/writer.hpp"

#include <algorithm>
#include <stdexcept>

#include "core/errors.hpp"
#include "core/pe/offsets.hpp"
#include "core/pe/structs.hpp"
#include "utils/bytes.hpp"
#include "utils/endian.hpp"

namespace twilight::pe {

namespace {

namespace ofs = offsets;

void put(std::span<std::uint8_t> image, std::size_t offset, std::uint64_t value, std::size_t width) {
    utils::write_le(image, offset, value, width);
}

void write_optional_header(std::span<std::uint8_t> img, std::size_t o, const optional_header_t& h) {
    put(img, o + ofs::optional_header::magic, h.magic, 2);
    put(img, o + ofs::optional_header::major_linker_version, h.major_linker_version, 1);
    put(img, o + ofs::optional_header::minor_linker_version, h.minor_linker_version, 1);
    put(img, o + ofs::optional_header::size_of_code, h.size_of_code, 4);
    put(img, o + ofs::optional_header::size_of_initialized_data, h.size_of_initialized_data, 4);
    put(img, o + ofs::optional_header::size_of_uninitialized_data, h.size_of_uninitialized_data, 4);
    put(img, o + ofs::optional_header::address_of_entry_point, h.address_of_entry_point, 4);
    put(img, o + ofs::optional_header::base_of_code, h.base_of_code, 4);
    put(img, o + ofs::optional_header::image_base, h.image_base, 8);
    put(img, o + ofs::optional_header::section_alignment, h.section_alignment, 4);
    put(img, o + ofs::optional_header::file_alignment, h.file_alignment, 4);
    put(img, o + ofs::optional_header::major_operating_system_version, h.major_operating_system_version, 2);
    put(img, o + ofs::optional_header::minor_operating_system_version, h.minor_operating_system_version, 2);
    put(img, o + ofs::optional_header::major_image_version, h.major_image_version, 2);
    put(img, o + ofs::optional_header::minor_image_version, h.minor_image_version, 2);
    put(img, o + ofs::optional_header::major_subsystem_version, h.major_subsystem_version, 2);
    put(img, o + ofs::optional_header::minor_subsystem_version, h.minor_subsystem_version, 2);
    put(img, o + ofs::optional_header::win32_version_value, h.win32_version_value, 4);
    put(img, o + ofs::optional_header::size_of_image, h.size_of_image, 4);
    put(img, o + ofs::optional_header::size_of_headers, h.size_of_headers, 4);
    put(img, o + ofs::optional_header::check_sum, h.check_sum, 4);
    put(img, o + ofs::optional_header::subsystem, h.subsystem, 2);
    put(img, o + ofs::optional_header::dll_characteristics, h.dll_characteristics, 2);
    put(img, o + ofs::optional_header::size_of_stack_reserve, h.size_of_stack_reserve, 8);
    put(img, o + ofs::optional_header::size_of_stack_commit, h.size_of_stack_commit, 8);
    put(img, o + ofs::optional_header::size_of_heap_reserve, h.size_of_heap_reserve, 8);
    put(img, o + ofs::optional_header::size_of_heap_commit, h.size_of_heap_commit, 8);
    put(img, o + ofs::optional_header::loader_flags, h.loader_flags, 4);
    put(img, o + ofs::optional_header::number_of_rva_and_sizes, h.number_of_rva_and_sizes, 4);
}

void write_section_header(std::span<std::uint8_t> img, std::size_t o, const section_header_t& s) {
    for (std::size_t i = 0; i < s.name.size(); ++i)
        img[o + ofs::section_header::name + i] = static_cast<std::uint8_t>(s.name[i]);
    put(img, o + ofs::section_header::virtual_size, s.virtual_size, 4);
    put(img, o + ofs::section_header::virtual_address, s.virtual_address, 4);
    put(img, o + ofs::section_header::size_of_raw_data, s.size_of_raw_data, 4);
    put(img, o + ofs::section_header::pointer_to_raw_data, s.pointer_to_raw_data, 4);
    put(img, o + ofs::section_header::pointer_to_relocations, s.pointer_to_relocations, 4);
    put(img, o + ofs::section_header::pointer_to_linenumbers, s.pointer_to_linenumbers, 4);
    put(img, o + ofs::section_header::number_of_relocations, s.number_of_relocations, 2);
    put(img, o + ofs::section_header::number_of_linenumbers, s.number_of_linenumbers, 2);
    put(img, o + ofs::section_header::characteristics, s.characteristics, 4);
}

}

void write_headers_in_place(const file_t& f, std::span<std::uint8_t> image) {
    if (f.sections.size() != f.file.number_of_sections)
        throw error_t("section count differs from the parsed headers; use the section writer");

    const std::size_t nt = f.nt_offset;
    const std::size_t fh = nt + 4;
    const std::size_t opt = fh + file_header_size;
    const std::size_t table = opt + f.file.size_of_optional_header;
    const std::size_t table_end = table + f.sections.size() * section_header_size;
    if (table_end > image.size())
        throw std::invalid_argument("image is smaller than its headers");

    put(image, 0, dos_magic, 2);
    put(image, ofs::e_lfanew, f.dos.e_lfanew, 4);
    put(image, nt, nt_signature, 4);

    put(image, fh + ofs::file_header::machine, f.file.machine, 2);
    put(image, fh + ofs::file_header::number_of_sections, f.file.number_of_sections, 2);
    put(image, fh + ofs::file_header::time_date_stamp, f.file.time_date_stamp, 4);
    put(image, fh + ofs::file_header::pointer_to_symbol_table, f.file.pointer_to_symbol_table, 4);
    put(image, fh + ofs::file_header::number_of_symbols, f.file.number_of_symbols, 4);
    put(image, fh + ofs::file_header::size_of_optional_header, f.file.size_of_optional_header, 2);
    put(image, fh + ofs::file_header::characteristics, f.file.characteristics, 2);

    write_optional_header(image, opt, f.optional);

    const std::size_t dir_count = std::min<std::size_t>(f.optional.number_of_rva_and_sizes, data_directory_count);
    for (std::size_t i = 0; i < dir_count; ++i) {
        const std::size_t o = opt + ofs::optional_header::directories + i * data_directory_size;
        put(image, o, f.directories[i].virtual_address, 4);
        put(image, o + 4, f.directories[i].size, 4);
    }

    for (std::size_t i = 0; i < f.sections.size(); ++i)
        write_section_header(image, table + i * section_header_size, f.sections[i]);
}

std::vector<std::uint8_t> write_image(const file_t& f, std::span<const std::uint8_t> original) {
    std::vector<std::uint8_t> out(original.begin(), original.end());
    write_headers_in_place(f, out);
    return out;
}

}
