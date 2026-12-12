#include "core/output.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <utility>
#include <vector>

#include "core/errors.hpp"
#include "core/image.hpp"
#include "core/layout/layout.hpp"
#include "core/model/function.hpp"
#include "core/pe/directories.hpp"
#include "core/pe/offsets.hpp"
#include "core/pe/resources.hpp"
#include "core/pe/structs.hpp"
#include "core/pe/tables.hpp"
#include "core/pe/writer.hpp"
#include "core/runtime/tls.hpp"
#include "core/unwind/unwind_build.hpp"
#include "utils/bytes.hpp"
#include "utils/endian.hpp"

namespace twilight {

namespace {

constexpr std::uint32_t scn_code = 0x00000020;
constexpr std::uint32_t scn_initialized_data = 0x00000040;
constexpr std::uint32_t scn_execute = 0x20000000;
constexpr std::uint32_t scn_read = 0x40000000;
constexpr std::uint32_t scn_write = 0x80000000;
constexpr std::uint16_t reloc_highlow = 3;
constexpr std::uint16_t reloc_dir64 = 10;
constexpr std::size_t trampoline_size = 5;
constexpr std::uint64_t code_alignment = 16;
constexpr std::size_t relocation_directory = static_cast<std::size_t>(pe::directory_type_t::relocations);
constexpr std::size_t exception_directory = static_cast<std::size_t>(pe::directory_type_t::exception);
constexpr std::size_t tls_directory = static_cast<std::size_t>(pe::directory_type_t::tls);
constexpr std::size_t resource_directory = static_cast<std::size_t>(pe::directory_type_t::resources);

struct patch_t {
    std::uint64_t rva;
    std::vector<std::uint8_t> bytes;
};

struct new_section_t {
    std::string name;
    std::uint32_t characteristics;
    std::uint64_t rva;
    std::vector<std::uint8_t> content;
};

std::uint64_t align_up(std::uint64_t value, std::uint64_t alignment) {
    return (value + alignment - 1) / alignment * alignment;
}

void append_le(std::vector<std::uint8_t>& out, std::uint64_t value, std::size_t width) {
    for (std::size_t i = 0; i < width; ++i)
        out.push_back(static_cast<std::uint8_t>(value >> (8 * i)));
}

std::uint32_t characteristics_of(section_flags_t flags) {
    std::uint32_t c = 0;
    if (has_flag(flags, section_flags_t::read))
        c |= scn_read;
    if (has_flag(flags, section_flags_t::write))
        c |= scn_write;
    if (has_flag(flags, section_flags_t::execute))
        c |= scn_execute | scn_code;
    else
        c |= scn_initialized_data;
    return c;
}

std::size_t file_offset_of(const pe::file_t& f, std::uint64_t rva, std::size_t length) {
    for (const pe::section_header_t& s : f.sections) {
        const std::uint64_t start = s.virtual_address;
        const std::uint64_t span = std::max<std::uint64_t>(s.virtual_size, s.size_of_raw_data);
        if (rva >= start && rva < start + span) {
            const std::uint64_t within = rva - start;
            if (within + length > s.size_of_raw_data)
                throw error_t("patch lies outside the bytes stored in its section");
            return static_cast<std::size_t>(s.pointer_to_raw_data + within);
        }
    }
    throw error_t("patch address is outside every section");
}

std::vector<std::pair<std::uint32_t, bool>> read_relocations(const image_t& image) {
    std::vector<std::pair<std::uint32_t, bool>> out;
    const pe::file_t& f = image.handle_headers();
    const auto dir = pe::find_directory(f, pe::directory_type_t::relocations);
    if (!dir)
        return out;
    const auto& file = image.handle_file();
    const auto off = pe::rva_to_offset(f, dir->virtual_address);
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

struct unwind_data_t {
    std::vector<std::uint8_t> bytes;
    std::size_t table_offset = 0;
    std::size_t table_size = 0;
};

unwind_data_t build_unwind(const image_t& image, const layout_t& lay, const std::vector<function_t*>& placed,
                           std::uint64_t base, std::uint64_t info_rva) {
    const std::vector<pe::runtime_function_t> original =
        pe::read_runtime_functions(image.handle_headers(), image.handle_file());
    auto original_entry = [&](std::uint32_t begin) -> const pe::runtime_function_t* {
        for (const pe::runtime_function_t& rf : original)
            if (rf.begin_address == begin)
                return &rf;
        return nullptr;
    };

    std::set<std::uint32_t> replaced;
    for (const function_t* fn : placed)
        if (!fn->handle_is_new())
            replaced.insert(static_cast<std::uint32_t>(fn->handle_addr() - base));

    std::vector<runtime_entry_t> entries;
    for (const pe::runtime_function_t& rf : original)
        if (replaced.count(rf.begin_address) == 0)
            entries.push_back({rf.begin_address, rf.end_address, rf.unwind_info_address});

    unwind_data_t out;
    auto place_info = [&](const std::vector<std::uint8_t>& info) {
        while (out.bytes.size() % 4 != 0)
            out.bytes.push_back(0);
        const auto rva = static_cast<std::uint32_t>(info_rva + out.bytes.size());
        out.bytes.insert(out.bytes.end(), info.begin(), info.end());
        return rva;
    };

    for (function_t* fn : placed) {
        const std::string name(fn->handle_name());
        const std::uint64_t start = lay.handle_addr(fn);
        const std::uint64_t end = lay.handle_end(fn);
        const std::span<const std::uint8_t> code = std::span<const std::uint8_t>(lay.handle_bytes())
                                                       .subspan(static_cast<std::size_t>(start - lay.handle_base()),
                                                                static_cast<std::size_t>(end - start));
        const std::optional<frame_t> frame = fn->handle_frame();
        const pe::runtime_function_t* old = nullptr;
        if (!fn->handle_is_new())
            old = original_entry(static_cast<std::uint32_t>(fn->handle_addr() - base));

        std::uint32_t info = 0;
        if (old != nullptr) {
            const std::span<const std::uint8_t> old_info = image.handle_readable(base + old->unwind_info_address);
            if (has_handler_or_chain(old_info))
                throw unwind_error_t("function '" + name +
                                     "' has an exception handler or chained unwind data, which version one cannot move");
            if (frame) {
                info = place_info(encode_frame(*frame, code, start, name));
            } else {
                const std::size_t prolog = prolog_size_of(old_info);
                const std::span<const std::uint8_t> old_code = image.handle_readable(fn->handle_addr());
                const bool same_prolog =
                    code.size() >= prolog && old_code.size() >= prolog &&
                    std::equal(code.begin(), code.begin() + static_cast<std::ptrdiff_t>(prolog), old_code.begin());
                info = same_prolog ? old->unwind_info_address : place_info(encode_frame(frame_t{}, code, start, name));
            }
        } else {
            info = place_info(encode_frame(frame.value_or(frame_t{}), code, start, name));
        }
        entries.push_back({static_cast<std::uint32_t>(start - base), static_cast<std::uint32_t>(end - base), info});
    }

    while (out.bytes.size() % 4 != 0)
        out.bytes.push_back(0);
    out.table_offset = out.bytes.size();
    const std::vector<std::uint8_t> table = serialize_runtime_table(std::move(entries));
    out.table_size = table.size();
    out.bytes.insert(out.bytes.end(), table.begin(), table.end());
    return out;
}

}

std::vector<std::uint8_t> build_output(const image_t& image) {
    if (image.handle_has_control_flow_guard())
        throw guard_error_t("the input has Control Flow Guard tables, which version one does not rewrite");

    pe::file_t f = image.handle_headers();
    std::vector<std::uint8_t> out = image.handle_file();
    const std::uint64_t base = image.handle_image_base();
    const std::uint32_t section_alignment = f.optional.section_alignment;
    const std::uint32_t file_alignment = f.optional.file_alignment;
    const std::vector<section_t*> sections = image.handle_sections();
    const std::size_t original = image.handle_original_section_count();

    for (std::size_t i = 0; i < original; ++i) {
        const pe::section_header_t& sh = f.sections[i];
        const auto mem = sections[i]->handle_bytes();
        const std::size_t n = std::min<std::size_t>(sh.size_of_raw_data, mem.size());
        if (n == 0)
            continue;
        const auto dest = out.begin() + static_cast<std::ptrdiff_t>(sh.pointer_to_raw_data);
        if (!std::equal(mem.begin(), mem.begin() + static_cast<std::ptrdiff_t>(n), dest))
            std::copy_n(mem.begin(), n, dest);
    }

    std::vector<function_t*> placed;
    for (function_t* fn : image.handle_functions())
        if (fn->handle_is_new() || fn->handle_is_modified())
            placed.push_back(fn);

    // The save creates no section. Everything it adds goes into the space the developer set, in this
    // order: the TLS block, the resource tree, the placed code, then the relocation and unwind tables.
    // Offsets are counted from the start of the space.
    const section_t* space = image.handle_space();
    std::size_t space_index = sections.size();
    for (std::size_t i = 0; i < sections.size(); ++i)
        if (sections[i] == space)
            space_index = i;
    const bool space_is_input = space != nullptr && space_index < original;
    // A section from the input file is written after its data. A section you added is written from its start.
    const std::uint64_t space_base = space_is_input ? align_up(image.handle_section_end(space), code_alignment) : 0;
    std::uint64_t space_capacity = 0;
    if (space != nullptr) {
        const std::uint64_t limit = image.handle_section_limit(space);
        space_capacity = limit > space_base ? limit - space_base : 0;
    }
    const std::uint64_t space_rva = space != nullptr ? space->handle_addr() - base + space_base : 0;
    std::uint64_t used = 0;
    std::uint64_t content_end = 0;
    auto reserve = [&used, &content_end](std::uint64_t size) {
        const std::uint64_t at = used;
        used = align_up(used + size, code_alignment);
        content_end = at + size;
        return at;
    };

    const std::vector<function_t*> tls_added = image.handle_tls_callbacks();
    const std::optional<tls_directory_t> old_tls =
        tls_added.empty() ? std::nullopt : read_tls_directory(f, image.handle_file());
    std::uint64_t tls_offset = 0;
    if (!tls_added.empty()) {
        const std::size_t count = (old_tls ? old_tls->callbacks.size() : 0) + tls_added.size();
        tls_offset = reserve(tls_block_size(count));
    }
    const std::uint64_t tls_rva = space_rva + tls_offset;
    const std::vector<resource_t>* resource_changes = image.handle_resource_changes();
    std::uint64_t res_offset = 0;
    std::vector<std::uint8_t> res_bytes;
    if (resource_changes != nullptr && !resource_changes->empty()) {
        res_offset = used;
        res_bytes = pe::write_resources(*resource_changes, static_cast<std::uint32_t>(space_rva + res_offset));
        reserve(res_bytes.size());
    }
    const std::uint64_t res_rva = space_rva + res_offset;
    const std::uint64_t code_offset = used;
    const std::uint64_t code_rva = space_rva + code_offset;
    const bool resources_added = resource_changes != nullptr && !resource_changes->empty();
    if (space == nullptr && (!placed.empty() || !tls_added.empty() || resources_added || !image.handle_fixups().empty()))
        throw error_t("saving adds code, tables or data, and no space is set for them. Add a section with "
                      "handle_add_section and pass it to handle_set_space");
    std::unique_ptr<layout_t> lay;
    if (!placed.empty())
        lay = std::make_unique<layout_t>(placed, base + code_rva);

    auto function_address = [&](function_t* fn) -> std::uint64_t {
        if (lay && std::find(placed.begin(), placed.end(), fn) != placed.end())
            return lay->handle_addr(fn);
        return fn->handle_addr();
    };

    std::vector<patch_t> trampolines;
    for (function_t* fn : placed) {
        if (fn->handle_is_new())
            continue;
        if (fn->handle_size() < trampoline_size)
            throw layout_error_t("function '" + std::string(fn->handle_name()) + "' is too small to redirect");
        const std::uint64_t entry = fn->handle_addr();
        const auto disp = static_cast<std::int64_t>(lay->handle_addr(fn)) -
                          static_cast<std::int64_t>(entry + trampoline_size);
        if (disp < std::numeric_limits<std::int32_t>::min() || disp > std::numeric_limits<std::int32_t>::max())
            throw layout_error_t("redirect target is out of range");
        patch_t p{entry - base, {0xE9}};
        append_le(p.bytes, static_cast<std::uint64_t>(disp), 4);
        trampolines.push_back(std::move(p));
    }

    std::vector<patch_t> patches = trampolines;
    std::map<std::uint32_t, bool> sites;
    for (const data_fixup_t& fx : image.handle_fixups()) {
        std::uint64_t value = 0;
        switch (fx.target.kind) {
        case target_kind_t::address:
            value = fx.target.address;
            break;
        case target_kind_t::function:
            value = function_address(fx.target.function);
            break;
        case target_kind_t::label:
            throw error_t("label fix-ups are not supported on data");
        case target_kind_t::none:
            throw error_t("fix-up without a target");
        }
        const bool wide = fx.kind == fixup_type_t::abs64;
        patch_t p{fx.site - base, {}};
        append_le(p.bytes, value, wide ? 8 : 4);
        patches.push_back(std::move(p));
        sites[static_cast<std::uint32_t>(fx.site - base)] = wide;
    }
    if (lay)
        for (const relocation_t& r : lay->handle_relocations())
            sites[static_cast<std::uint32_t>(r.address - base)] = r.wide;

    std::optional<tls_block_t> tls_block;
    if (!tls_added.empty()) {
        std::vector<std::uint64_t> callbacks = old_tls ? old_tls->callbacks : std::vector<std::uint64_t>{};
        for (function_t* fn : tls_added)
            callbacks.push_back(lay->handle_addr(fn));
        tls_block = build_tls_block(base + tls_rva, old_tls, callbacks);
        for (std::size_t offset : tls_block->pointer_offsets)
            sites[static_cast<std::uint32_t>(tls_rva + offset)] = true;
    }

    bool reloc_changed = !sites.empty();
    std::map<std::uint32_t, bool> kept;
    for (const auto& [site, wide] : read_relocations(image)) {
        const std::uint64_t width = wide ? 8 : 4;
        bool overwritten = false;
        for (const patch_t& t : trampolines)
            if (site < t.rva + t.bytes.size() && site + width > t.rva)
                overwritten = true;
        if (overwritten) {
            reloc_changed = true;
            continue;
        }
        kept.emplace(site, wide);
    }
    for (const auto& [site, wide] : sites)
        kept[site] = wide;
    const std::vector<std::uint8_t> reloc_table = build_relocation_table(kept);

    std::uint64_t reloc_rva = 0;
    std::uint64_t exception_rva = 0;
    std::size_t exception_size = 0;
    std::vector<std::uint8_t> code_bytes;
    const bool need_code = lay != nullptr || (reloc_changed && !reloc_table.empty());
    if (need_code) {
        code_bytes = lay ? lay->handle_bytes() : std::vector<std::uint8_t>{};
        code_bytes.resize(static_cast<std::size_t>(align_up(code_bytes.size(), code_alignment)), 0xCC);
        reloc_rva = code_rva + code_bytes.size();
        if (reloc_changed)
            code_bytes.insert(code_bytes.end(), reloc_table.begin(), reloc_table.end());
        if (lay) {
            while (code_bytes.size() % 4 != 0)
                code_bytes.push_back(0);
            const unwind_data_t unwind = build_unwind(image, *lay, placed, base, code_rva + code_bytes.size());
            exception_rva = code_rva + code_bytes.size() + unwind.table_offset;
            exception_size = unwind.table_size;
            code_bytes.insert(code_bytes.end(), unwind.bytes.begin(), unwind.bytes.end());
        }
        reserve(code_bytes.size());
    }

    if (content_end > 0) {
        if (space == nullptr)
            throw error_t("saving adds " + std::to_string(content_end) +
                          " bytes of code and tables, and no space is set for them. Add a section with "
                          "handle_add_section, or pick a section from the input file, and pass it to handle_set_space");
        const std::string space_name(space->handle_name());
        if (!has_flag(space->handle_flags(), section_flags_t::read))
            throw error_t("the space '" + space_name + "' must be readable");
        if (need_code && !has_flag(space->handle_flags(), section_flags_t::execute))
            throw error_t("the space '" + space_name + "' must be executable, because functions are placed in it");
        if (tls_block && !has_flag(space->handle_flags(), section_flags_t::write))
            throw error_t("the space '" + space_name + "' must be writable, because the TLS block is placed in it");
        if (content_end > space_capacity)
            throw error_t("the space '" + space_name + "' has room for " + std::to_string(space_capacity) +
                          " bytes, but saving needs " + std::to_string(content_end) + " bytes");
    }

    // What the space holds after save: its current bytes, with the TLS block, the resource tree and the
    // code written at their offsets from the space's start.
    std::vector<std::uint8_t> space_bytes;
    if (space != nullptr && content_end > 0) {
        const auto mem = space->handle_bytes();
        space_bytes.assign(mem.begin(), mem.end());
        auto at = [&space_bytes](std::uint64_t offset) {
            return space_bytes.begin() + static_cast<std::ptrdiff_t>(offset);
        };
        if (tls_block)
            std::copy(tls_block->bytes.begin(), tls_block->bytes.end(), at(space_base + tls_offset));
        if (!res_bytes.empty())
            std::copy(res_bytes.begin(), res_bytes.end(), at(space_base + res_offset));
        if (!code_bytes.empty())
            std::copy(code_bytes.begin(), code_bytes.end(), at(space_base + code_offset));
    }

    std::vector<new_section_t> added;
    for (std::size_t i = original; i < sections.size(); ++i) {
        const section_t* s = sections[i];
        const auto mem = s->handle_bytes();
        std::vector<std::uint8_t> content = s == space && !space_bytes.empty()
                                                ? space_bytes
                                                : std::vector<std::uint8_t>(mem.begin(), mem.end());
        added.push_back({std::string(s->handle_name()), characteristics_of(s->handle_flags()), s->handle_addr() - base,
                         std::move(content)});
    }

    const std::size_t table_bytes = f.nt_offset + 4 + pe::file_header_size + f.file.size_of_optional_header +
                                    (f.sections.size() + added.size()) * pe::section_header_size;
    if (table_bytes > f.optional.size_of_headers)
        throw error_t("the section table needs " + std::to_string(table_bytes) + " bytes of headers, but the file has " +
                      std::to_string(f.optional.size_of_headers) +
                      ". Saving would have to move the file's data, so it is refused. Add fewer sections.");

    for (new_section_t& ns : added) {
        const std::uint64_t ptr = align_up(out.size(), file_alignment);
        out.resize(static_cast<std::size_t>(ptr), 0);
        const std::uint64_t raw = align_up(ns.content.size(), file_alignment);
        out.insert(out.end(), ns.content.begin(), ns.content.end());
        out.resize(static_cast<std::size_t>(ptr + raw), 0);

        pe::section_header_t sh{};
        for (std::size_t k = 0; k < ns.name.size() && k < sh.name.size(); ++k)
            sh.name[k] = ns.name[k];
        sh.virtual_size = static_cast<std::uint32_t>(ns.content.size());
        sh.virtual_address = static_cast<std::uint32_t>(ns.rva);
        sh.size_of_raw_data = static_cast<std::uint32_t>(raw);
        sh.pointer_to_raw_data = static_cast<std::uint32_t>(ptr);
        sh.characteristics = ns.characteristics;
        f.sections.push_back(sh);
    }
    f.file.number_of_sections = static_cast<std::uint16_t>(f.sections.size());

    // Sections from the input file that grew, and the input space, get their new virtual size. Their raw
    // bytes are already in the output: they lie inside the raw data, which is never moved.
    bool grown = false;
    for (std::size_t i = 0; i < original; ++i) {
        pe::section_header_t& sh = f.sections[i];
        const std::uint64_t end = image.handle_section_end(sections[i]);
        const std::uint64_t before = sh.virtual_size != 0 ? sh.virtual_size : sh.size_of_raw_data;
        if (end != before) {
            sh.virtual_size = static_cast<std::uint32_t>(end);
            grown = true;
        }
    }
    if (space_is_input && content_end > 0) {
        pe::section_header_t& sh = f.sections[space_index];
        const std::size_t n = std::min<std::size_t>(sh.size_of_raw_data, space_bytes.size());
        std::copy_n(space_bytes.begin(), n, out.begin() + static_cast<std::ptrdiff_t>(sh.pointer_to_raw_data));
        sh.virtual_size = static_cast<std::uint32_t>(space_base + content_end);
        grown = true;
    }

    if (!added.empty() || grown) {
        std::uint64_t image_end = 0;
        for (const pe::section_header_t& s : f.sections)
            image_end = std::max<std::uint64_t>(image_end, static_cast<std::uint64_t>(s.virtual_address) +
                                                               std::max<std::uint64_t>(s.virtual_size, s.size_of_raw_data));
        f.optional.size_of_image = static_cast<std::uint32_t>(
            std::max<std::uint64_t>(f.optional.size_of_image, align_up(image_end, section_alignment)));
    }

    if (reloc_changed) {
        pe::data_directory_t& d = f.directories[relocation_directory];
        if (reloc_table.empty()) {
            d = {0, 0};
        } else {
            d.virtual_address = static_cast<std::uint32_t>(reloc_rva);
            d.size = static_cast<std::uint32_t>(reloc_table.size());
        }
    }

    if (tls_block) {
        pe::data_directory_t& d = f.directories[tls_directory];
        d.virtual_address = static_cast<std::uint32_t>(tls_rva + tls_directory_offset);
        d.size = static_cast<std::uint32_t>(tls_directory_size);
    }

    if (lay) {
        pe::data_directory_t& d = f.directories[exception_directory];
        d.virtual_address = static_cast<std::uint32_t>(exception_rva);
        d.size = static_cast<std::uint32_t>(exception_size);
    }

    if (resource_changes != nullptr) {
        pe::data_directory_t& d = f.directories[resource_directory];
        d.virtual_address = res_bytes.empty() ? std::uint32_t{0} : static_cast<std::uint32_t>(res_rva);
        d.size = static_cast<std::uint32_t>(res_bytes.size());
    }

    pe::write_headers_in_place(f, out);

    for (const patch_t& p : patches) {
        const auto at = static_cast<std::ptrdiff_t>(file_offset_of(f, p.rva, p.bytes.size()));
        std::copy(p.bytes.begin(), p.bytes.end(), out.begin() + at);
    }
    return out;
}

}
