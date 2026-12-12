#include "core/rebase/grow.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <map>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <utility>
#include <vector>

#include "core/code/decode.hpp"
#include "core/code/zydis_bridge.hpp"
#include "core/errors.hpp"
#include "core/pe/directories.hpp"
#include "core/pe/enums.hpp"
#include "core/pe/relocations.hpp"
#include "core/pe/tables.hpp"
#include "core/pe/writer.hpp"
#include "utils/endian.hpp"

namespace twilight::rebase {

namespace {

constexpr std::uint32_t scn_execute = 0x20000000;
constexpr std::uint8_t unwind_ehandler = 0x1;
constexpr std::uint8_t unwind_uhandler = 0x2;
constexpr std::uint8_t unwind_chain = 0x4;
constexpr std::size_t security_index = static_cast<std::size_t>(pe::directory_type_t::security);
constexpr std::size_t relocation_index = static_cast<std::size_t>(pe::directory_type_t::relocations);
constexpr std::size_t delay_index = 13;
constexpr std::size_t com_index = 14;
constexpr std::int64_t int32_min = std::numeric_limits<std::int32_t>::min();
constexpr std::int64_t int32_max = std::numeric_limits<std::int32_t>::max();

std::uint64_t align_up(std::uint64_t value, std::uint64_t alignment) {
    return alignment == 0 ? value : (value + alignment - 1) / alignment * alignment;
}

std::string hex(std::uint64_t value) {
    static constexpr char digits[] = "0123456789ABCDEF";
    std::string out = "0x";
    for (int shift = 28; shift >= 0; shift -= 4)
        out.push_back(digits[(value >> shift) & 0xF]);
    return out;
}

// The directory at `index`, if the file has it.
std::optional<pe::data_directory_t> directory(const pe::file_t& f, std::size_t index) {
    if (index >= f.optional.number_of_rva_and_sizes || index >= pe::data_directory_count)
        return std::nullopt;
    const pe::data_directory_t& d = f.directories[index];
    if (d.virtual_address == 0 && d.size == 0)
        return std::nullopt;
    return d;
}

// Rewrites one file. Each table is read from the old file, and its new values are written into `out` at the
// new position of the bytes they came from. `done_` records each position written, so a value is rebased once.
class rebaser_t {
public:
    rebaser_t(std::span<const std::uint8_t> file, const pe::file_t& old, pe::file_t& next,
              std::vector<std::uint8_t>& out, const address_move_t& move, std::uint64_t ins, std::uint64_t draw)
        : file_(file), old_(old), next_(next), out_(out), move_(move), ins_(ins), draw_(draw) {}

    void run(const std::vector<switch_table_t>& tables) {
        directories();
        if (auto d = directory(old_, static_cast<std::size_t>(pe::directory_type_t::exports)))
            exports(*d);
        if (auto d = directory(old_, static_cast<std::size_t>(pe::directory_type_t::imports)))
            imports(*d);
        if (auto d = directory(old_, delay_index))
            delay_imports(*d);
        if (auto d = directory(old_, static_cast<std::size_t>(pe::directory_type_t::resources)))
            resources(*d);
        if (auto d = directory(old_, static_cast<std::size_t>(pe::directory_type_t::exception)))
            exceptions(*d);
        if (auto d = directory(old_, static_cast<std::size_t>(pe::directory_type_t::debug)))
            debug(*d);
        if (directory(old_, com_index))
            throw error_t("managed images cannot be rebased yet");
        for (const pe::section_header_t& sh : old_.sections)
            if ((sh.characteristics & scn_execute) != 0)
                code(sh);
        for (const switch_table_t& t : tables)
            jump_table(t);
        if (auto d = directory(old_, relocation_index))
            relocations(*d);
    }

private:
    std::span<const std::uint8_t> file_;
    const pe::file_t& old_;
    pe::file_t& next_;
    std::vector<std::uint8_t>& out_;
    const address_move_t& move_;
    std::uint64_t ins_;
    std::uint64_t draw_;
    std::set<std::uint64_t> done_;
    std::optional<std::vector<pe::import_entry_t>> imports_;

    // The new file offset of the bytes that were at `old` in the old file.
    std::uint64_t fo(std::uint64_t old) const { return old >= ins_ ? old + draw_ : old; }
    std::uint64_t mv(std::uint64_t rva, bool is_end = false) const { return map_rva(move_, rva, is_end); }

    void need(std::uint64_t offset, std::uint64_t length) const {
        if (offset > file_.size() || length > file_.size() - offset)
            throw error_t("the file is truncated at offset " + hex(offset));
    }
    std::uint8_t r8(std::uint64_t offset) const {
        need(offset, 1);
        return file_[static_cast<std::size_t>(offset)];
    }
    std::uint32_t r32(std::uint64_t offset) const {
        need(offset, 4);
        return utils::read_le32(file_, static_cast<std::size_t>(offset));
    }
    std::uint64_t r64(std::uint64_t offset) const {
        need(offset, 8);
        return utils::read_le64(file_, static_cast<std::size_t>(offset));
    }
    void store(std::uint64_t old, std::uint64_t value, std::size_t width) {
        need(old, width);
        utils::write_le(std::span<std::uint8_t>(out_), static_cast<std::size_t>(fo(old)), value, width);
    }
    bool first(std::uint64_t old) { return done_.insert(old).second; }

    // The file offset of an RVA in the old file.
    std::uint64_t at(std::uint64_t rva) const {
        const auto offset = pe::rva_to_offset(old_, static_cast<std::uint32_t>(rva));
        if (!offset)
            throw error_t("RVA " + hex(rva) + " is not in the file");
        return *offset;
    }

    // A 32-bit RVA field. A zero value means none.
    void rva32(std::uint64_t old, bool is_end = false) {
        if (!first(old))
            return;
        const std::uint32_t value = r32(old);
        if (value != 0)
            store(old, mv(value, is_end), 4);
    }

    // An import name or ordinal entry: a 64-bit RVA when the top bit is clear.
    void thunk(std::uint64_t old) {
        if (!first(old))
            return;
        const std::uint64_t value = r64(old);
        if (value != 0 && (value >> 63) == 0)
            store(old, mv(value), 8);
    }
    void thunks(std::uint64_t old) {
        for (std::uint64_t k = 0;; k += 8) {
            if (r64(old + k) == 0)
                break;
            thunk(old + k);
        }
    }

    void directories() {
        for (std::size_t i = 0; i < pe::data_directory_count; ++i) {
            const pe::data_directory_t& d = old_.directories[i];
            if (d.virtual_address == 0)
                continue;
            // The security directory holds a file offset, not an RVA.
            next_.directories[i].virtual_address = static_cast<std::uint32_t>(
                i == security_index ? fo(d.virtual_address) : mv(d.virtual_address));
        }
        if (old_.optional.address_of_entry_point != 0)
            next_.optional.address_of_entry_point =
                static_cast<std::uint32_t>(mv(old_.optional.address_of_entry_point));
        if (old_.file.pointer_to_symbol_table != 0)
            next_.file.pointer_to_symbol_table = static_cast<std::uint32_t>(fo(old_.file.pointer_to_symbol_table));
    }

    void exports(const pe::data_directory_t& dir) {
        const std::uint64_t base = at(dir.virtual_address);
        rva32(base + 12);
        rva32(base + 28);
        rva32(base + 32);
        rva32(base + 36);
        const std::uint32_t functions = r32(base + 20);
        const std::uint32_t names = r32(base + 24);
        if (r32(base + 28) != 0) {
            const std::uint64_t table = at(r32(base + 28));
            for (std::uint64_t i = 0; i < functions; ++i)
                rva32(table + 4 * i);
        }
        if (r32(base + 32) != 0) {
            const std::uint64_t table = at(r32(base + 32));
            for (std::uint64_t i = 0; i < names; ++i)
                rva32(table + 4 * i);
        }
    }

    void imports(const pe::data_directory_t& dir) {
        for (std::uint64_t d = at(dir.virtual_address);; d += 20) {
            const std::uint32_t lookup = r32(d);
            const std::uint32_t stamp = r32(d + 4);
            const std::uint32_t chain = r32(d + 8);
            const std::uint32_t name = r32(d + 12);
            const std::uint32_t address = r32(d + 16);
            if (lookup == 0 && stamp == 0 && chain == 0 && name == 0 && address == 0)
                break;
            if (lookup != 0)
                rva32(d);
            rva32(d + 12);
            rva32(d + 16);
            if (const std::uint32_t names = lookup != 0 ? lookup : address; names != 0)
                thunks(at(names));
            // A bound import table holds addresses in its address table, which are not RVAs.
            if (stamp == 0 && address != 0)
                thunks(at(address));
        }
    }

    void delay_imports(const pe::data_directory_t& dir) {
        for (std::uint64_t d = at(dir.virtual_address);; d += 32) {
            const std::uint32_t attributes = r32(d);
            if (attributes == 0 && r32(d + 4) == 0 && r32(d + 8) == 0 && r32(d + 12) == 0 && r32(d + 16) == 0)
                break;
            if ((attributes & 1) == 0)
                throw error_t("delay imports with absolute addresses cannot be rebased yet");
            for (std::uint64_t field : {4ull, 8ull, 12ull, 16ull, 20ull, 24ull})
                rva32(d + field);
            if (r32(d + 16) != 0)
                thunks(at(r32(d + 16)));
            if (r32(d + 12) != 0)
                thunks(at(r32(d + 12)));
        }
    }

    // A resource directory is a tree in the file. Its entries hold offsets from the root of the tree, and each
    // leaf points at data by RVA.
    void resource_directory(std::uint64_t root, std::uint64_t dir, int depth) {
        if (depth > 3)
            throw error_t("the resource tree is too deep to rebase");
        const std::uint32_t named = static_cast<std::uint32_t>(r8(dir + 12)) | (static_cast<std::uint32_t>(r8(dir + 13)) << 8);
        const std::uint32_t ids = static_cast<std::uint32_t>(r8(dir + 14)) | (static_cast<std::uint32_t>(r8(dir + 15)) << 8);
        for (std::uint32_t k = 0; k < named + ids; ++k) {
            const std::uint64_t entry = dir + 16 + 8ull * k;
            const std::uint32_t offset = r32(entry + 4);
            if ((offset & 0x80000000u) != 0)
                resource_directory(root, root + (offset & 0x7FFFFFFFu), depth + 1);
            else
                rva32(root + offset);
        }
    }

    void resources(const pe::data_directory_t& dir) {
        const std::uint64_t root = at(dir.virtual_address);
        resource_directory(root, root, 0);
    }

    // Rebases the chained entry of an unwind info, and queues the unwind info it names. Handler data is not
    // rebased, so an entry with a handler is refused.
    void unwind(std::uint32_t info_rva, std::vector<std::uint32_t>& pending) {
        const std::uint64_t info = at(info_rva);
        const std::uint8_t flags = static_cast<std::uint8_t>(r8(info) >> 3);
        const std::uint8_t codes = r8(info + 2);
        const std::uint64_t after_codes = info + 4 + 2ull * ((static_cast<std::uint64_t>(codes) + 1) & ~1ull);
        if ((flags & unwind_chain) != 0) {
            rva32(after_codes);
            rva32(after_codes + 4, true);
            rva32(after_codes + 8);
            pending.push_back(r32(after_codes + 8));
        }
        if ((flags & (unwind_ehandler | unwind_uhandler)) != 0)
            handler(info_rva, (flags & unwind_chain) != 0 ? after_codes + 12 : after_codes);
    }

    // The handler's RVA is followed by its data. Only __C_specific_handler is rebased: its scope table holds
    // RVAs, and its entries are begin, end, handler and jump target. Any other handler is refused.
    void handler(std::uint32_t info_rva, std::uint64_t at_handler) {
        const std::uint32_t handler_rva = r32(at_handler);
        const std::string name = import_name_at_thunk(handler_rva);
        if (name != "__C_specific_handler")
            throw error_t("the function at unwind info " + hex(info_rva) + " has the exception handler " +
                          (name.empty() ? std::string("at ") + hex(handler_rva) : name) +
                          ", whose data cannot be rebased yet");
        rva32(at_handler);
        const std::uint64_t data = at_handler + 4;
        const std::uint32_t count = r32(data);
        for (std::uint64_t i = 0; i < count; ++i) {
            const std::uint64_t entry = data + 4 + 16 * i;
            rva32(entry);
            rva32(entry + 4, true);
            rva32(entry + 8);
            rva32(entry + 12);
        }
    }

    // The name of the import that a thunk jumps through. A thunk is `jmp qword ptr [rip+disp]`.
    std::string import_name_at_thunk(std::uint32_t rva) {
        const std::uint64_t at_thunk = at(rva);
        if (r8(at_thunk) != 0xFF || r8(at_thunk + 1) != 0x25)
            return {};
        const auto disp = static_cast<std::int32_t>(r32(at_thunk + 2));
        const auto slot = static_cast<std::uint32_t>(rva + 6 + static_cast<std::int64_t>(disp));
        for (const pe::import_entry_t& imp : imports())
            if (imp.iat_rva == slot)
                return imp.name;
        return {};
    }

    const std::vector<pe::import_entry_t>& imports() {
        if (!imports_)
            imports_ = pe::read_imports(old_, file_);
        return *imports_;
    }

    void exceptions(const pe::data_directory_t& dir) {
        const std::uint64_t base = at(dir.virtual_address);
        std::vector<std::uint32_t> pending;
        for (std::uint64_t e = base; e + 12 <= base + dir.size; e += 12) {
            rva32(e);
            rva32(e + 4, true);
            pending.push_back(r32(e + 8));
            rva32(e + 8);
        }
        std::set<std::uint32_t> seen;
        while (!pending.empty()) {
            const std::uint32_t info = pending.back();
            pending.pop_back();
            if (seen.insert(info).second)
                unwind(info, pending);
        }
    }

    void debug(const pe::data_directory_t& dir) {
        const std::uint64_t base = at(dir.virtual_address);
        for (std::uint64_t e = base; e + 28 <= base + dir.size; e += 28) {
            rva32(e + 12);
            if (first(e + 24)) {
                const std::uint32_t raw = r32(e + 24);
                if (raw != 0)
                    store(e + 24, fo(raw), 4);
            }
        }
    }

    // Every executable section is decoded in order. An instruction whose RIP-relative operand or relative branch
    // target moved has its displacement rewritten. The sweep starts at the section start, so data that sits
    // among the instructions may be misread.
    void code(const pe::section_header_t& sh) {
        const std::uint64_t size = std::min<std::uint64_t>(sh.size_of_raw_data, pe::virtual_span(sh));
        std::uint64_t pos = 0;
        while (pos < size) {
            const std::uint64_t old = sh.pointer_to_raw_data + pos;
            const std::uint64_t rva = sh.virtual_address + pos;
            const std::uint64_t avail = std::min<std::uint64_t>(15, file_.size() - old);
            decoded_t d;
            try {
                d = code::decode(file_.subspan(static_cast<std::size_t>(old), static_cast<std::size_t>(avail)),
                                 old_.optional.image_base + rva);
            } catch (const error_t&) {
                ++pos;
                continue;
            }
            patch(d, rva, old);
            pos += d.bytes.size();
        }
    }

    void patch(const decoded_t& d, std::uint64_t rva, std::uint64_t old) {
        const std::uint64_t base = old_.optional.image_base;
        const std::uint64_t length = d.bytes.size();
        const std::uint64_t new_rva = mv(rva);
        for (const operand_t& op : d.info.operands) {
            if (op.type != operand_type_t::mem || !op.rip_relative)
                continue;
            const std::uint64_t target = rva + length + static_cast<std::uint64_t>(op.value);
            const auto old_disp = op.value;
            const auto new_disp = static_cast<std::int64_t>(mv(target) - (new_rva + length));
            if (new_disp == old_disp)
                break;
            if (new_disp < int32_min || new_disp > int32_max)
                throw error_t("a RIP-relative operand at " + hex(base + rva) + " no longer reaches its target");
            const std::size_t field = code::bridge::rip_displacement_offset(d.bytes);
            if (field == code::bridge::no_displacement)
                throw error_t("cannot find the displacement of the instruction at " + hex(base + rva));
            store(old + field, static_cast<std::uint64_t>(new_disp), 4);
            break;
        }
        const bool branch = d.info.relative && (d.info.branch == branch_type_t::jump ||
                                                d.info.branch == branch_type_t::conditional ||
                                                d.info.branch == branch_type_t::call);
        if (!branch)
            return;
        const std::uint64_t target = d.info.target - base;
        const auto old_rel = static_cast<std::int64_t>(target - (rva + length));
        const auto new_rel = static_cast<std::int64_t>(mv(target) - (new_rva + length));
        if (new_rel == old_rel)
            return;
        // Two-byte branches are the short forms, with an 8-bit displacement. Everything else has 32 bits.
        const std::size_t field_size = length == 2 ? 1 : 4;
        if (field_size == 1 && (new_rel < -128 || new_rel > 127))
            throw error_t("the short branch at " + hex(base + rva) +
                          " no longer reaches its target; branch relaxation is not supported yet");
        if (field_size == 4 && (new_rel < int32_min || new_rel > int32_max))
            throw error_t("the branch at " + hex(base + rva) + " no longer reaches its target");
        store(old + length - field_size, static_cast<std::uint64_t>(new_rel), field_size);
    }

    // Jump table entries are offsets from the table's base. Each one is rewritten so that it still reaches the
    // same target from the base's new position.
    void jump_table(const switch_table_t& t) {
        const std::uint64_t base = old_.optional.image_base;
        const std::uint64_t table = at(t.table - base);
        const std::uint64_t base_rva = t.base - base;
        const std::uint64_t new_base = mv(base_rva);
        for (std::size_t i = 0; i < t.entries; ++i) {
            const std::uint64_t old = table + 4 * i;
            if (!first(old))
                continue;
            const auto entry = static_cast<std::int32_t>(r32(old));
            const std::uint64_t target = base_rva + static_cast<std::uint64_t>(static_cast<std::int64_t>(entry));
            const auto new_entry = static_cast<std::int64_t>(mv(target) - new_base);
            if (new_entry < int32_min || new_entry > int32_max)
                throw error_t("a jump table entry at " + hex(t.table + 4 * i) + " no longer fits");
            store(old, static_cast<std::uint64_t>(new_entry), 4);
        }
    }

    // Absolute addresses are rewritten where they sit. The table is rebuilt for the moved sites, and it must
    // fit in the old table's space.
    void relocations(const pe::data_directory_t& dir) {
        const std::uint64_t base = old_.optional.image_base;
        const std::uint64_t base32 = base & 0xFFFFFFFFu;
        std::map<std::uint32_t, bool> moved;
        for (const auto& [site, wide] : pe::read_relocations(old_, file_)) {
            const std::uint64_t old = at(site);
            if (wide) {
                const std::uint64_t value = r64(old);
                if (value >= base && value - base < old_.optional.size_of_image)
                    store(old, base + mv(value - base), 8);
            } else {
                const std::uint32_t value = r32(old);
                if (value >= base32 && value - base32 < old_.optional.size_of_image)
                    store(old, base32 + mv(value - base32), 4);
            }
            moved[static_cast<std::uint32_t>(mv(site))] = wide;
        }
        const std::vector<std::uint8_t> table = pe::build_relocation_table(moved);
        if (table.size() > dir.size)
            throw error_t("the base relocation table would grow from " + std::to_string(dir.size) + " to " +
                          std::to_string(table.size()) + " bytes, which cannot be rebased yet");
        const std::uint64_t start = at(dir.virtual_address);
        for (std::uint64_t i = 0; i < dir.size; ++i)
            store(start + i, i < table.size() ? table[static_cast<std::size_t>(i)] : 0, 1);
        next_.directories[relocation_index].size = static_cast<std::uint32_t>(table.size());
    }
};

}

std::uint64_t map_rva(const address_move_t& move, std::uint64_t rva, bool is_end) {
    if (is_end)
        for (const section_move_t& s : move.sections)
            if (rva == s.old_rva + s.old_size)
                return s.new_rva + s.new_size;
    const section_move_t* best = nullptr;
    for (const section_move_t& s : move.sections)
        if (s.old_rva <= rva && (best == nullptr || s.old_rva > best->old_rva))
            best = &s;
    if (best == nullptr)
        return rva;
    if (rva < best->old_rva + best->old_size)
        return best->new_rva + (rva - best->old_rva);
    return best->new_rva + best->new_size + (rva - (best->old_rva + best->old_size));
}

std::vector<std::uint8_t> grow_section(std::span<const std::uint8_t> file, const pe::file_t& headers,
                                       std::size_t index, std::uint64_t new_size,
                                       const std::vector<switch_table_t>& tables, address_move_t& move) {
    if (index >= headers.sections.size())
        throw error_t("the section does not exist");
    const pe::section_header_t sec = headers.sections[index];
    const std::uint64_t old_size = pe::virtual_span(sec);
    if (new_size <= old_size)
        throw error_t("the section must grow: it is " + std::to_string(old_size) + " bytes");
    if (sec.size_of_raw_data == 0)
        throw error_t("the section has no raw data to grow into");
    if (!directory(headers, relocation_index))
        throw error_t("the image has no base relocations, so its absolute addresses cannot be rebased");
    if (headers.optional.file_alignment == 0 || headers.optional.section_alignment == 0)
        throw error_t("the image has no alignments");

    const std::uint64_t old_raw = sec.size_of_raw_data;
    const std::uint64_t ins = sec.pointer_to_raw_data + old_raw;
    const std::uint64_t raw_needed = align_up(new_size, headers.optional.file_alignment);
    const std::uint64_t draw = raw_needed > old_raw ? raw_needed - old_raw : 0;
    const std::uint64_t sa = headers.optional.section_alignment;
    const auto dsec = static_cast<std::int64_t>(align_up(sec.virtual_address + new_size, sa)) -
                      static_cast<std::int64_t>(align_up(sec.virtual_address + old_size, sa));

    // Sections that start after this one move by the change in its aligned end.
    move.sections.clear();
    for (std::size_t i = 0; i < headers.sections.size(); ++i) {
        const pe::section_header_t& s = headers.sections[i];
        section_move_t t;
        t.old_rva = s.virtual_address;
        t.old_size = pe::virtual_span(s);
        t.new_rva = s.virtual_address > sec.virtual_address
                        ? static_cast<std::uint64_t>(static_cast<std::int64_t>(s.virtual_address) + dsec)
                        : s.virtual_address;
        t.new_size = i == index ? new_size : t.old_size;
        move.sections.push_back(t);
    }

    // The file, with zeros inserted after the section's raw data.
    std::vector<std::uint8_t> out;
    out.reserve(static_cast<std::size_t>(file.size() + draw));
    out.insert(out.end(), file.begin(), file.begin() + static_cast<std::ptrdiff_t>(ins));
    out.insert(out.end(), static_cast<std::size_t>(draw), 0);
    out.insert(out.end(), file.begin() + static_cast<std::ptrdiff_t>(ins), file.end());
    // The bytes the section gains are zeros, even where its old raw data held padding.
    for (std::uint64_t o = old_size; o < std::min(new_size, old_raw); ++o)
        out[static_cast<std::size_t>(sec.pointer_to_raw_data + o)] = 0;

    pe::file_t next = headers;
    rebaser_t rebaser(file, headers, next, out, move, ins, draw);
    rebaser.run(tables);

    for (std::size_t i = 0; i < headers.sections.size(); ++i) {
        pe::section_header_t& s = next.sections[i];
        s.virtual_address = static_cast<std::uint32_t>(move.sections[i].new_rva);
        if (headers.sections[i].pointer_to_raw_data >= ins)
            s.pointer_to_raw_data = static_cast<std::uint32_t>(headers.sections[i].pointer_to_raw_data + draw);
    }
    next.sections[index].virtual_size = static_cast<std::uint32_t>(new_size);
    next.sections[index].size_of_raw_data = static_cast<std::uint32_t>(old_raw + draw);

    std::uint64_t image_end = 0;
    for (const section_move_t& t : move.sections)
        image_end = std::max<std::uint64_t>(image_end, t.new_rva + t.new_size);
    next.optional.size_of_image = static_cast<std::uint32_t>(align_up(image_end, sa));

    pe::write_headers_in_place(next, out);
    return out;
}

}
