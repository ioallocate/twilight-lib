#include "core/runtime/tls.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

#include "core/errors.hpp"
#include "core/pe/directories.hpp"
#include "core/pe/structs.hpp"
#include "utils/endian.hpp"

namespace twilight {

namespace {

constexpr std::size_t array_offset = tls_directory_offset + tls_directory_size;
constexpr std::size_t pointer_size = 8;
constexpr std::size_t alignment = 16;

std::size_t align_up(std::size_t value, std::size_t alignment_unit) {
    return (value + alignment_unit - 1) / alignment_unit * alignment_unit;
}

}

std::optional<tls_directory_t> read_tls_directory(const pe::file_t& f, std::span<const std::uint8_t> file) {
    const auto dir = pe::find_directory(f, pe::directory_type_t::tls);
    if (!dir || dir->virtual_address == 0)
        return std::nullopt;
    const auto off = pe::rva_to_offset(f, dir->virtual_address);
    if (!off || *off + tls_directory_size > file.size())
        throw error_t("the TLS directory lies outside the file");

    const std::size_t at = *off;
    tls_directory_t t;
    t.start_raw = utils::read_le64(file, at);
    t.end_raw = utils::read_le64(file, at + 8);
    t.index = utils::read_le64(file, at + 16);
    const std::uint64_t callbacks = utils::read_le64(file, at + 24);
    t.zero_fill = utils::read_le32(file, at + 32);
    t.characteristics = utils::read_le32(file, at + 36);

    if (callbacks == 0)
        return t;
    if (callbacks < f.optional.image_base)
        throw error_t("the TLS callback array lies below the image base");
    const auto array = pe::rva_to_offset(f, static_cast<std::uint32_t>(callbacks - f.optional.image_base));
    if (!array)
        throw error_t("the TLS callback array lies outside the file");
    for (std::size_t pos = *array; pos + pointer_size <= file.size(); pos += pointer_size) {
        const std::uint64_t callback = utils::read_le64(file, pos);
        if (callback == 0)
            break;
        t.callbacks.push_back(callback);
    }
    return t;
}

std::size_t tls_block_size(std::size_t callback_count) {
    return align_up(array_offset + pointer_size * (callback_count + 1), alignment);
}

tls_block_t build_tls_block(std::uint64_t section_va, const std::optional<tls_directory_t>& existing,
                            const std::vector<std::uint64_t>& callbacks) {
    tls_block_t out;
    out.bytes.assign(tls_block_size(callbacks.size()), 0);
    std::span<std::uint8_t> bytes(out.bytes);
    const std::size_t dir = tls_directory_offset;

    const std::uint64_t index = existing ? existing->index : section_va;
    const std::uint64_t array = section_va + array_offset;
    utils::write_le(bytes, dir + 16, index, 8);
    utils::write_le(bytes, dir + 24, array, 8);
    out.pointer_offsets.push_back(dir + 16);
    out.pointer_offsets.push_back(dir + 24);
    if (existing) {
        utils::write_le(bytes, dir + 0, existing->start_raw, 8);
        utils::write_le(bytes, dir + 8, existing->end_raw, 8);
        utils::write_le(bytes, dir + 32, existing->zero_fill, 4);
        utils::write_le(bytes, dir + 36, existing->characteristics, 4);
        if (existing->start_raw != 0)
            out.pointer_offsets.push_back(dir + 0);
        if (existing->end_raw != 0)
            out.pointer_offsets.push_back(dir + 8);
    }

    for (std::size_t i = 0; i < callbacks.size(); ++i) {
        const std::size_t at = array_offset + pointer_size * i;
        utils::write_le(bytes, at, callbacks[i], 8);
        out.pointer_offsets.push_back(at);
    }
    return out;
}

}
