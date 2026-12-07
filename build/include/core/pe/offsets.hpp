#pragma once

#include <cstddef>

namespace twilight::pe::offsets {

inline constexpr std::size_t e_lfanew = 0x3C;

namespace file_header {
inline constexpr std::size_t machine = 0;
inline constexpr std::size_t number_of_sections = 2;
inline constexpr std::size_t time_date_stamp = 4;
inline constexpr std::size_t pointer_to_symbol_table = 8;
inline constexpr std::size_t number_of_symbols = 12;
inline constexpr std::size_t size_of_optional_header = 16;
inline constexpr std::size_t characteristics = 18;
}

namespace optional_header {
inline constexpr std::size_t magic = 0;
inline constexpr std::size_t major_linker_version = 2;
inline constexpr std::size_t minor_linker_version = 3;
inline constexpr std::size_t size_of_code = 4;
inline constexpr std::size_t size_of_initialized_data = 8;
inline constexpr std::size_t size_of_uninitialized_data = 12;
inline constexpr std::size_t address_of_entry_point = 16;
inline constexpr std::size_t base_of_code = 20;
inline constexpr std::size_t image_base = 24;
inline constexpr std::size_t section_alignment = 32;
inline constexpr std::size_t file_alignment = 36;
inline constexpr std::size_t major_operating_system_version = 40;
inline constexpr std::size_t minor_operating_system_version = 42;
inline constexpr std::size_t major_image_version = 44;
inline constexpr std::size_t minor_image_version = 46;
inline constexpr std::size_t major_subsystem_version = 48;
inline constexpr std::size_t minor_subsystem_version = 50;
inline constexpr std::size_t win32_version_value = 52;
inline constexpr std::size_t size_of_image = 56;
inline constexpr std::size_t size_of_headers = 60;
inline constexpr std::size_t check_sum = 64;
inline constexpr std::size_t subsystem = 68;
inline constexpr std::size_t dll_characteristics = 70;
inline constexpr std::size_t size_of_stack_reserve = 72;
inline constexpr std::size_t size_of_stack_commit = 80;
inline constexpr std::size_t size_of_heap_reserve = 88;
inline constexpr std::size_t size_of_heap_commit = 96;
inline constexpr std::size_t loader_flags = 104;
inline constexpr std::size_t number_of_rva_and_sizes = 108;
inline constexpr std::size_t directories = 112;
}

namespace section_header {
inline constexpr std::size_t name = 0;
inline constexpr std::size_t virtual_size = 8;
inline constexpr std::size_t virtual_address = 12;
inline constexpr std::size_t size_of_raw_data = 16;
inline constexpr std::size_t pointer_to_raw_data = 20;
inline constexpr std::size_t pointer_to_relocations = 24;
inline constexpr std::size_t pointer_to_linenumbers = 28;
inline constexpr std::size_t number_of_relocations = 32;
inline constexpr std::size_t number_of_linenumbers = 34;
inline constexpr std::size_t characteristics = 36;
}

}
