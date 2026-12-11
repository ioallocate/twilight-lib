#define NOMINMAX
#define WIN32_LEAN_AND_MEAN

#include "core/pe/resources.hpp"

#include <algorithm>
#include <cstddef>
#include <optional>
#include <string>
#include <utility>

#include "core/errors.hpp"
#include "core/pe/directories.hpp"
#include "utils/bytes.hpp"
#include "utils/endian.hpp"

#include <windows.h>

namespace twilight {

std::wstring to_upper_case(std::wstring text) {
    if (text.empty())
        return text;
    const int length = static_cast<int>(text.size());
    std::wstring folded(text.size(), L'\0');
    const int written = LCMapStringEx(LOCALE_NAME_INVARIANT, LCMAP_UPPERCASE, text.c_str(), length, folded.data(),
                                      length, nullptr, nullptr, 0);
    if (written != length)
        throw error_t("cannot upper-case a resource name");
    return folded;
}

}

namespace twilight::pe {

namespace {

constexpr std::size_t directory_header_size = 16;
constexpr std::size_t directory_entry_size = 8;
constexpr std::size_t data_entry_size = 16;
constexpr std::size_t tree_depth = 3;
constexpr std::size_t data_alignment = 8;
constexpr std::uint32_t high_bit = 0x80000000u;
constexpr std::uint32_t offset_mask = 0x7FFFFFFFu;
constexpr std::uint32_t id_mask = 0xFFFFu;

struct tree_reader_t {
    std::span<const std::uint8_t> file;
    const file_t* headers;
    std::size_t root;
    std::vector<resource_t>* out;
};

resource_id_t read_name(const tree_reader_t& reader, std::size_t offset) {
    const std::size_t at = reader.root + offset;
    if (!utils::range_fits(at, 2, reader.file.size()))
        throw error_t("resource name lies outside the file");
    const std::size_t length = utils::read_le16(reader.file, at);
    if (!utils::range_fits(at + 2, length * 2, reader.file.size()))
        throw error_t("resource name lies outside the file");
    std::wstring text;
    text.reserve(length);
    for (std::size_t i = 0; i < length; ++i)
        text.push_back(static_cast<wchar_t>(utils::read_le16(reader.file, at + 2 + i * 2)));
    return resource_id_t(std::move(text));
}

void read_leaf(const tree_reader_t& reader, std::size_t entry, const std::vector<resource_id_t>& path) {
    if (!utils::range_fits(entry, data_entry_size, reader.file.size()))
        throw error_t("resource data entry is truncated");
    const std::uint32_t data_rva = utils::read_le32(reader.file, entry);
    const std::uint32_t size = utils::read_le32(reader.file, entry + 4);
    const std::uint32_t code_page = utils::read_le32(reader.file, entry + 8);
    const std::optional<std::size_t> offset = rva_to_offset(*reader.headers, data_rva);
    if (!offset || !utils::range_fits(*offset, size, reader.file.size()))
        throw error_t("resource data lies outside the file");
    const std::span<const std::uint8_t> bytes = reader.file.subspan(*offset, size);
    reader.out->push_back(resource_t{path[0], path[1], path[2].id(), code_page,
                                     std::vector<std::uint8_t>(bytes.begin(), bytes.end())});
}

void walk(const tree_reader_t& reader, std::size_t dir, std::size_t depth, std::vector<resource_id_t>& path) {
    const std::size_t total = reader.file.size();
    if (!utils::range_fits(dir, directory_header_size, total))
        throw error_t("resource directory is truncated");
    const std::size_t named = utils::read_le16(reader.file, dir + 12);
    const std::size_t ids = utils::read_le16(reader.file, dir + 14);
    const std::size_t count = named + ids;
    const std::size_t first = dir + directory_header_size;
    if (!utils::range_fits(first, count * directory_entry_size, total))
        throw error_t("resource directory is truncated");

    for (std::size_t i = 0; i < count; ++i) {
        const std::size_t entry = first + i * directory_entry_size;
        const std::uint32_t name_field = utils::read_le32(reader.file, entry);
        const std::uint32_t link = utils::read_le32(reader.file, entry + 4);
        resource_id_t id = (name_field & high_bit) != 0
                               ? read_name(reader, name_field & offset_mask)
                               : resource_id_t(static_cast<std::uint16_t>(name_field & id_mask));
        path.push_back(id);
        if ((link & high_bit) != 0) {
            if (depth + 1 >= tree_depth)
                throw error_t("resource directory nests too deeply");
            walk(reader, reader.root + (link & offset_mask), depth + 1, path);
        } else {
            if (depth + 1 != tree_depth)
                throw error_t("resource data entry is at the wrong level");
            if (path[2].is_named())
                throw error_t("resource languages must be numeric");
            read_leaf(reader, reader.root + link, path);
        }
        path.pop_back();
    }
}

bool item_less(const resource_t& a, const resource_t& b) {
    if (const int c = compare_resource_ids(a.type, b.type); c != 0)
        return c < 0;
    if (const int c = compare_resource_ids(a.name, b.name); c != 0)
        return c < 0;
    return a.language < b.language;
}

bool same_at(const resource_t& a, const resource_t& b, std::size_t level) {
    if (level == 0)
        return compare_resource_ids(a.type, b.type) == 0;
    if (level == 1)
        return compare_resource_ids(a.name, b.name) == 0;
    return a.language == b.language;
}

resource_id_t key_at(const resource_t& item, std::size_t level) {
    if (level == 0)
        return item.type;
    if (level == 1)
        return item.name;
    return resource_id_t(item.language);
}

class tree_writer_t {
public:
    explicit tree_writer_t(std::uint32_t base_rva) : base_rva_(base_rva) {}

    std::size_t write_directory(std::span<const resource_t* const> items, std::size_t level) {
        std::vector<std::pair<std::size_t, std::size_t>> groups;
        for (std::size_t begin = 0; begin < items.size();) {
            std::size_t end = begin + 1;
            while (end < items.size() && same_at(*items[begin], *items[end], level))
                ++end;
            groups.emplace_back(begin, end);
            begin = end;
        }

        std::size_t named = 0;
        for (const auto& group : groups)
            if (key_at(*items[group.first], level).is_named())
                ++named;

        const std::size_t header = bytes_.size();
        bytes_.resize(header + directory_header_size, 0);
        utils::write_le(bytes_, header + 12, named, 2);
        utils::write_le(bytes_, header + 14, groups.size() - named, 2);

        const std::size_t first = bytes_.size();
        bytes_.resize(first + groups.size() * directory_entry_size, 0);
        for (std::size_t i = 0; i < groups.size(); ++i) {
            const std::size_t entry = first + i * directory_entry_size;
            const std::size_t start = groups[i].first;
            const resource_t& item = *items[start];
            const resource_id_t key = key_at(item, level);
            if (key.is_named())
                names_.emplace_back(entry, key.name());
            else
                utils::write_le(bytes_, entry, key.id(), 4);

            if (level + 1 < tree_depth) {
                const std::size_t child = write_directory(items.subspan(start, groups[i].second - start), level + 1);
                utils::write_le(bytes_, entry + 4, high_bit | child, 4);
            } else {
                const std::size_t leaf = bytes_.size();
                bytes_.resize(leaf + data_entry_size, 0);
                utils::write_le(bytes_, leaf + 4, item.data.size(), 4);
                utils::write_le(bytes_, leaf + 8, item.code_page, 4);
                leaves_.emplace_back(leaf, &item);
                utils::write_le(bytes_, entry + 4, leaf, 4);
            }
        }
        return header;
    }

    std::vector<std::uint8_t> finish() {
        for (const auto& [entry, text] : names_) {
            if (text.size() > 0xFFFFu)
                throw error_t("resource name is too long");
            const std::size_t at = bytes_.size();
            bytes_.resize(at + 2 + text.size() * 2, 0);
            utils::write_le(bytes_, at, text.size(), 2);
            for (std::size_t i = 0; i < text.size(); ++i)
                utils::write_le(bytes_, at + 2 + i * 2, static_cast<std::uint16_t>(text[i]), 2);
            utils::write_le(bytes_, entry, high_bit | at, 4);
        }
        for (const auto& [leaf, item] : leaves_) {
            while (bytes_.size() % data_alignment != 0)
                bytes_.push_back(0);
            const std::size_t at = bytes_.size();
            bytes_.insert(bytes_.end(), item->data.begin(), item->data.end());
            utils::write_le(bytes_, leaf, static_cast<std::uint64_t>(base_rva_) + at, 4);
        }
        return std::move(bytes_);
    }

private:
    std::uint32_t base_rva_;
    std::vector<std::uint8_t> bytes_;
    std::vector<std::pair<std::size_t, std::wstring>> names_;
    std::vector<std::pair<std::size_t, const resource_t*>> leaves_;
};

}

std::vector<resource_t> read_resources(const file_t& f, std::span<const std::uint8_t> file) {
    std::vector<resource_t> out;
    const std::optional<data_directory_t> dir = find_directory(f, directory_type_t::resources);
    if (!dir)
        return out;
    const std::optional<std::size_t> root = rva_to_offset(f, dir->virtual_address);
    if (!root)
        throw error_t("resource directory lies outside the file");
    const tree_reader_t reader{file, &f, *root, &out};
    std::vector<resource_id_t> path;
    walk(reader, *root, 0, path);
    return out;
}

std::vector<std::uint8_t> write_resources(std::span<const resource_t> items, std::uint32_t base_rva) {
    std::vector<const resource_t*> sorted;
    sorted.reserve(items.size());
    for (const resource_t& item : items)
        sorted.push_back(&item);
    std::sort(sorted.begin(), sorted.end(),
              [](const resource_t* a, const resource_t* b) { return item_less(*a, *b); });

    tree_writer_t writer(base_rva);
    writer.write_directory(sorted, 0);
    return writer.finish();
}

}
