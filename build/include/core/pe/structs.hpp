#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <vector>

namespace twilight::pe {

inline constexpr std::uint16_t dos_magic = 0x5A4D;
inline constexpr std::uint32_t nt_signature = 0x00004550;
inline constexpr std::uint16_t machine_x64 = 0x8664;
inline constexpr std::uint16_t magic_pe32_plus = 0x020B;

inline constexpr std::size_t dos_header_size = 64;
inline constexpr std::size_t file_header_size = 20;
inline constexpr std::size_t optional_header_fixed_size = 112;
inline constexpr std::size_t data_directory_count = 16;
inline constexpr std::size_t data_directory_size = 8;
inline constexpr std::size_t section_header_size = 40;

struct dos_header_t {
    std::uint16_t e_magic;
    std::uint32_t e_lfanew;
};

struct file_header_t {
    std::uint16_t machine;
    std::uint16_t number_of_sections;
    std::uint32_t time_date_stamp;
    std::uint32_t pointer_to_symbol_table;
    std::uint32_t number_of_symbols;
    std::uint16_t size_of_optional_header;
    std::uint16_t characteristics;
};

struct optional_header_t {
    std::uint16_t magic;
    std::uint8_t major_linker_version;
    std::uint8_t minor_linker_version;
    std::uint32_t size_of_code;
    std::uint32_t size_of_initialized_data;
    std::uint32_t size_of_uninitialized_data;
    std::uint32_t address_of_entry_point;
    std::uint32_t base_of_code;
    std::uint64_t image_base;
    std::uint32_t section_alignment;
    std::uint32_t file_alignment;
    std::uint16_t major_operating_system_version;
    std::uint16_t minor_operating_system_version;
    std::uint16_t major_image_version;
    std::uint16_t minor_image_version;
    std::uint16_t major_subsystem_version;
    std::uint16_t minor_subsystem_version;
    std::uint32_t win32_version_value;
    std::uint32_t size_of_image;
    std::uint32_t size_of_headers;
    std::uint32_t check_sum;
    std::uint16_t subsystem;
    std::uint16_t dll_characteristics;
    std::uint64_t size_of_stack_reserve;
    std::uint64_t size_of_stack_commit;
    std::uint64_t size_of_heap_reserve;
    std::uint64_t size_of_heap_commit;
    std::uint32_t loader_flags;
    std::uint32_t number_of_rva_and_sizes;
};

struct data_directory_t {
    std::uint32_t virtual_address;
    std::uint32_t size;
};

struct runtime_function_t {
    std::uint32_t begin_address;
    std::uint32_t end_address;
    std::uint32_t unwind_info_address;
};

struct section_header_t {
    std::array<char, 8> name;
    std::uint32_t virtual_size;
    std::uint32_t virtual_address;
    std::uint32_t size_of_raw_data;
    std::uint32_t pointer_to_raw_data;
    std::uint32_t pointer_to_relocations;
    std::uint32_t pointer_to_linenumbers;
    std::uint16_t number_of_relocations;
    std::uint16_t number_of_linenumbers;
    std::uint32_t characteristics;
};

struct file_t {
    dos_header_t dos;
    std::size_t nt_offset;
    file_header_t file;
    optional_header_t optional;
    std::array<data_directory_t, data_directory_count> directories;
    std::vector<section_header_t> sections;
};

}
