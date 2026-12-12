#include "core/pe/relocations.hpp"

#include <cstddef>

#include "core/errors.hpp"
#include "core/pe/directories.hpp"
#include "utils/bytes.hpp"
#include "utils/endian.hpp"

namespace twilight::pe {

namespace {

constexpr std::uint16_t reloc_highlow = 3;
constexpr std::uint16_t reloc_dir64 = 10;

void append_le(std::vector<std::uint8_t>& out, std::uint64_t value, std::size_t width) {
    for (std::size_t i = 0; i < width; ++i)
        out.push_back(static_cast<std::uint8_t>(value >> (8 * i)));
}

}

std::vector<std::pair<std::uint32_t, bool>> read_relocations(const file_t& f, std::span<const std::uint8_t> file) {
    std::vector<std::pair<std::uint32_t, bool>> out;
    const auto dir = find_directory(f, directory_type_t::relocations);
    if (!dir)
        return out;
    const auto off = rva_to_offset(f, dir->virtual_address);
    if (!off || !utils::range_fits(*off, dir->size, file.size()))
        throw error_t("relocation directory lies outside the file");

    std::size_t pos = *off;
    const std::size_t end = *off + dir->size;
    while (pos + 8 <= end) {
        const std::uint32_t page = utils::read_le32(file, pos);
        const std::uint32_t block = utils::read_le32(file, pos + 4);
        if (block < 8 || pos + block > end)
            break;
        for (std::size_t k = 8; k + 2 <= block; k += 2) {
            const std::uint16_t entry = utils::read_le16(file, pos + k);
            const auto type = static_cast<std::uint16_t>(entry >> 12);
            const std::uint32_t site = page + (entry & 0xFFFu);
            if (type == reloc_dir64)
                out.emplace_back(site, true);
            else if (type == reloc_highlow)
                out.emplace_back(site, false);
        }
        pos += block;
    }
    return out;
}

std::vector<std::uint8_t> build_relocation_table(const std::map<std::uint32_t, bool>& sites) {
    std::map<std::uint32_t, std::vector<std::uint16_t>> pages;
    for (const auto& [site, wide] : sites) {
        const auto type = static_cast<std::uint16_t>(wide ? reloc_dir64 : reloc_highlow);
        pages[site & ~0xFFFu].push_back(static_cast<std::uint16_t>((type << 12) | (site & 0xFFFu)));
    }
    std::vector<std::uint8_t> out;
    for (auto& [page, entries] : pages) {
        if (entries.size() % 2 != 0)
            entries.push_back(0);
        append_le(out, page, 4);
        append_le(out, 8 + 2 * entries.size(), 4);
        for (std::uint16_t e : entries)
            append_le(out, e, 2);
    }
    return out;
}

}
