#include "core/pe/tables.hpp"

#include <utility>

#include "core/pe/directories.hpp"
#include "core/pe/enums.hpp"
#include "core/pe/offsets.hpp"
#include "core/pe/parse_error.hpp"
#include "utils/bytes.hpp"
#include "utils/endian.hpp"

namespace twilight::pe {

namespace {

namespace ofs = offsets;

constexpr std::size_t runtime_function_size = 12;
constexpr std::size_t import_descriptor_size = 20;
constexpr std::size_t export_directory_size = 40;
constexpr std::size_t thunk_size = 8;
constexpr std::uint64_t ordinal_flag = 0x8000000000000000ULL;
constexpr std::size_t max_name_length = 4096;

[[noreturn]] void fail(parse_error_type_t type, std::size_t offset, const char* message) {
    throw parse_error_t(type, offset, message);
}

std::size_t directory_entry_offset(const file_t& f, directory_type_t type) {
    return f.nt_offset + 4 + file_header_size + ofs::optional_header::directories +
           static_cast<std::size_t>(type) * data_directory_size;
}

std::size_t locate(const file_t& f, std::span<const std::uint8_t> bytes, std::uint32_t rva, std::size_t length,
                   std::size_t fail_at, const char* message) {
    const auto off = rva_to_offset(f, rva);
    if (!off || !utils::range_fits(*off, length, bytes.size()))
        fail(parse_error_type_t::bad_directory, fail_at, message);
    return *off;
}

std::string read_cstring(const file_t& f, std::span<const std::uint8_t> bytes, std::uint32_t rva,
                         std::size_t fail_at) {
    const auto off = rva_to_offset(f, rva);
    if (!off)
        fail(parse_error_type_t::bad_directory, fail_at, "string lies outside every section");
    std::string out;
    for (std::size_t i = *off; i < bytes.size() && out.size() < max_name_length; ++i) {
        if (bytes[i] == 0)
            return out;
        out.push_back(static_cast<char>(bytes[i]));
    }
    fail(parse_error_type_t::bad_directory, fail_at, "unterminated string in a PE table");
}

}

std::vector<runtime_function_t> read_runtime_functions(const file_t& f, std::span<const std::uint8_t> bytes) {
    std::vector<runtime_function_t> out;
    const auto dir = find_directory(f, directory_type_t::exception);
    if (!dir)
        return out;

    const std::size_t entry = directory_entry_offset(f, directory_type_t::exception);
    if (dir->size % runtime_function_size != 0)
        fail(parse_error_type_t::bad_directory, entry, "exception directory size is not a multiple of 12");
    const std::size_t base = locate(f, bytes, dir->virtual_address, dir->size, entry,
                                    "exception directory lies outside its section");

    for (std::size_t o = base; o < base + dir->size; o += runtime_function_size) {
        runtime_function_t rf{};
        rf.begin_address = utils::read_le32(bytes, o);
        rf.end_address = utils::read_le32(bytes, o + 4);
        rf.unwind_info_address = utils::read_le32(bytes, o + 8);
        if (rf.begin_address == 0 && rf.end_address == 0 && rf.unwind_info_address == 0)
            continue;
        if (rf.begin_address >= rf.end_address)
            fail(parse_error_type_t::bad_directory, o, "runtime function begins at or after its end");
        out.push_back(rf);
    }
    return out;
}

std::uint8_t read_unwind_flags(const file_t& f, std::span<const std::uint8_t> bytes, const runtime_function_t& rf) {
    const auto offset = rva_to_offset(f, rf.unwind_info_address);
    if (!offset || *offset >= bytes.size())
        return 0;
    return static_cast<std::uint8_t>(bytes[*offset] >> 3);
}

std::vector<import_entry_t> read_imports(const file_t& f, std::span<const std::uint8_t> bytes) {
    std::vector<import_entry_t> out;
    const auto dir = find_directory(f, directory_type_t::imports);
    if (!dir)
        return out;

    const std::size_t entry = directory_entry_offset(f, directory_type_t::imports);
    const std::size_t first = locate(f, bytes, dir->virtual_address, import_descriptor_size, entry,
                                     "import directory lies outside its section");

    for (std::size_t o = first;; o += import_descriptor_size) {
        if (!utils::range_fits(o, import_descriptor_size, bytes.size()))
            fail(parse_error_type_t::bad_directory, entry, "import descriptor lies outside the file");

        const std::uint32_t original_first_thunk = utils::read_le32(bytes, o);
        const std::uint32_t name_rva = utils::read_le32(bytes, o + 12);
        const std::uint32_t first_thunk = utils::read_le32(bytes, o + 16);
        if (original_first_thunk == 0 && name_rva == 0 && first_thunk == 0)
            break;

        const std::string module = read_cstring(f, bytes, name_rva, o + 12);
        const std::uint32_t lookup_rva = original_first_thunk != 0 ? original_first_thunk : first_thunk;
        std::size_t t = locate(f, bytes, lookup_rva, thunk_size, o, "import lookup table lies outside its section");

        for (std::uint32_t i = 0;; ++i, t += thunk_size) {
            if (!utils::range_fits(t, thunk_size, bytes.size()))
                fail(parse_error_type_t::bad_directory, o, "import lookup table lies outside the file");
            const std::uint64_t value = utils::read_le64(bytes, t);
            if (value == 0)
                break;

            import_entry_t e{};
            e.module = module;
            e.iat_rva = first_thunk + i * static_cast<std::uint32_t>(thunk_size);
            if ((value & ordinal_flag) != 0) {
                e.by_ordinal = true;
                e.ordinal = static_cast<std::uint16_t>(value & 0xFFFF);
            } else {
                const auto hint_name_rva = static_cast<std::uint32_t>(value);
                e.name = read_cstring(f, bytes, hint_name_rva + 2, t);
            }
            out.push_back(std::move(e));
        }
    }
    return out;
}

std::vector<export_entry_t> read_exports(const file_t& f, std::span<const std::uint8_t> bytes) {
    std::vector<export_entry_t> out;
    const auto dir = find_directory(f, directory_type_t::exports);
    if (!dir)
        return out;

    const std::size_t entry = directory_entry_offset(f, directory_type_t::exports);
    const std::size_t d = locate(f, bytes, dir->virtual_address, export_directory_size, entry,
                                 "export directory lies outside its section");
    const std::uint32_t base = utils::read_le32(bytes, d + 16);
    const std::uint32_t function_count = utils::read_le32(bytes, d + 20);
    const std::uint32_t name_count = utils::read_le32(bytes, d + 24);
    const std::uint32_t functions_rva = utils::read_le32(bytes, d + 28);
    const std::uint32_t names_rva = utils::read_le32(bytes, d + 32);
    const std::uint32_t ordinals_rva = utils::read_le32(bytes, d + 36);
    if (name_count == 0)
        return out;

    const std::size_t functions = locate(f, bytes, functions_rva, 4ULL * function_count, entry,
                                         "export address table lies outside its section");
    const std::size_t names = locate(f, bytes, names_rva, 4ULL * name_count, entry,
                                     "export name table lies outside its section");
    const std::size_t ordinals = locate(f, bytes, ordinals_rva, 2ULL * name_count, entry,
                                        "export ordinal table lies outside its section");

    for (std::uint32_t i = 0; i < name_count; ++i) {
        const std::size_t name_at = names + 4ULL * i;
        const std::size_t ordinal_at = ordinals + 2ULL * i;
        const std::uint16_t index = utils::read_le16(bytes, ordinal_at);
        if (index >= function_count)
            fail(parse_error_type_t::bad_directory, ordinal_at, "export ordinal index is out of range");

        export_entry_t e{};
        e.name = read_cstring(f, bytes, utils::read_le32(bytes, name_at), name_at);
        e.ordinal = static_cast<std::uint16_t>(base + index);
        e.rva = utils::read_le32(bytes, functions + 4ULL * index);
        out.push_back(std::move(e));
    }
    return out;
}

}
