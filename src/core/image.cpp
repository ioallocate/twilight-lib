#include "core/image.hpp"

#include <algorithm>
#include <system_error>
#include <utility>

#include "core/disassembler.hpp"
#include "core/emitter.hpp"
#include "core/errors.hpp"
#include "core/output.hpp"
#include "core/pe/offsets.hpp"
#include "core/pe/resources.hpp"
#include "core/pe/tables.hpp"
#include "utils/endian.hpp"
#include "utils/bytes.hpp"
#include "utils/file.hpp"

namespace twilight {

namespace {

constexpr std::uint64_t guard_cf_function_table_offset = 128;
constexpr std::uint64_t guard_cf_function_count_offset = 136;
constexpr std::uint64_t guard_flags_offset = 144;
constexpr std::uint16_t image_dll_guard_cf = 0x4000;

std::uint64_t align_up(std::uint64_t value, std::uint64_t alignment) {
    return (value + alignment - 1) / alignment * alignment;
}

}

namespace {

void emit_default_terminate(emitter_t* e) {
    const operand_t args[] = {operand_t(0)};
    e->handle_call_api(api_t::exit_process, args);
}

feature_slot_t& slot_of(std::vector<feature_slot_t>& slots, feature_t slot) {
    const auto index = static_cast<std::size_t>(slot);
    if (index >= slots.size())
        throw error_t("unknown feature");
    return slots[index];
}

}

image_t::image_t(pe::file_t headers, std::vector<std::uint8_t> file)
    : headers_(std::move(headers)), file_(std::move(file)), original_sections_(headers_.sections.size()) {
    features_.push_back(feature_slot_t{"terminate", emit_default_terminate, nullptr});
}

std::uint64_t image_t::handle_entry_point() const noexcept {
    return headers_.optional.image_base + headers_.optional.address_of_entry_point;
}

std::optional<pe::data_directory_t> image_t::handle_directory(pe::directory_type_t type) const {
    return pe::find_directory(headers_, type);
}

bool image_t::handle_has_control_flow_guard() const {
    const auto dir = pe::find_directory(headers_, pe::directory_type_t::load_config);
    if (!dir)
        return false;
    const auto off = pe::rva_to_offset(headers_, dir->virtual_address);
    if (!off || !utils::range_fits(*off, guard_flags_offset + 4, file_.size()))
        return false;
    const std::size_t base = *off;
    const bool table = utils::read_le64(file_, base + guard_cf_function_table_offset) != 0 &&
                       utils::read_le64(file_, base + guard_cf_function_count_offset) != 0;
    const bool enforced = (headers_.optional.dll_characteristics & image_dll_guard_cf) != 0;
    return table || enforced;
}

std::vector<function_t*> image_t::handle_functions() const {
    std::vector<function_t*> out;
    out.reserve(functions_.size());
    for (const auto& f : functions_)
        out.push_back(f.get());
    return out;
}

void image_t::handle_add_marker_site(marker_site_t site) {
    marker_sites_.push_back(std::move(site));
}

function_t* image_t::handle_marked(std::string_view name) const {
    for (const marker_site_t& site : marker_sites_)
        if (site.name == name)
            return site.fn;
    return nullptr;
}

function_t* image_t::handle_function_at(std::uint64_t addr) const {
    for (const auto& f : functions_)
        if (f->handle_addr() == addr)
            return f.get();
    return nullptr;
}

section_t* image_t::handle_section(std::string_view name) const {
    for (const auto& s : sections_)
        if (s->handle_name() == name)
            return s.get();
    return nullptr;
}

section_t* image_t::handle_section_at(std::uint64_t addr) const {
    for (const auto& s : sections_)
        if (s->handle_contains(addr))
            return s.get();
    return nullptr;
}

std::vector<section_t*> image_t::handle_sections() const {
    std::vector<section_t*> out;
    out.reserve(sections_.size());
    for (const auto& s : sections_)
        out.push_back(s.get());
    return out;
}

std::vector<import_t*> image_t::handle_imports() const {
    std::vector<import_t*> out;
    out.reserve(imports_.size());
    for (const auto& i : imports_)
        out.push_back(i.get());
    return out;
}

std::vector<export_t*> image_t::handle_exports() const {
    std::vector<export_t*> out;
    out.reserve(exports_.size());
    for (const auto& e : exports_)
        out.push_back(e.get());
    return out;
}

std::span<const std::uint8_t> image_t::handle_readable(std::uint64_t addr) const {
    const section_t* s = handle_section_at(addr);
    if (s == nullptr)
        throw error_t("address is not mapped by any section");
    const auto bytes = s->handle_bytes();
    return bytes.subspan(static_cast<std::size_t>(addr - s->handle_addr()));
}

std::vector<resource_t>& image_t::resource_items() {
    if (!resources_)
        resources_ = pe::read_resources(headers_, file_);
    return *resources_;
}

const std::vector<resource_t>& image_t::handle_resources() {
    return resource_items();
}

const resource_t* image_t::handle_find_resource(const resource_id_t& type, const resource_id_t& name,
                                                std::optional<std::uint16_t> language) {
    for (const resource_t& item : resource_items()) {
        if (compare_resource_ids(item.type, type) != 0 || compare_resource_ids(item.name, name) != 0)
            continue;
        if (!language || item.language == *language)
            return &item;
    }
    return nullptr;
}

void image_t::handle_set_resource(const resource_id_t& type, const resource_id_t& name,
                                  std::span<const std::uint8_t> data, std::uint16_t language,
                                  std::uint32_t code_page) {
    std::vector<resource_t>& items = resource_items();
    resource_t* target = nullptr;
    for (resource_t& item : items) {
        if (compare_resource_ids(item.type, type) == 0 && compare_resource_ids(item.name, name) == 0 &&
            item.language == language) {
            target = &item;
            break;
        }
    }
    if (target == nullptr) {
        items.push_back(resource_t{type, name, language, code_page, {}});
        target = &items.back();
    }
    target->code_page = code_page;
    target->data.assign(data.begin(), data.end());
    resources_changed_ = true;
}

bool image_t::handle_remove_resource(const resource_id_t& type, const resource_id_t& name,
                                     std::optional<std::uint16_t> language) {
    std::vector<resource_t>& items = resource_items();
    const std::size_t removed = std::erase_if(items, [&](const resource_t& item) {
        return compare_resource_ids(item.type, type) == 0 && compare_resource_ids(item.name, name) == 0 &&
               (!language || item.language == *language);
    });
    if (removed == 0)
        return false;
    resources_changed_ = true;
    return true;
}

const std::vector<resource_t>* image_t::handle_resource_changes() const noexcept {
    return resources_changed_ ? &*resources_ : nullptr;
}

std::size_t image_t::section_index(const section_t* section) const {
    for (std::size_t i = 0; i < sections_.size(); ++i)
        if (sections_[i].get() == section)
            return i;
    throw error_t("the section is not part of this image");
}

void image_t::handle_set_space(section_t* space) {
    if (space == nullptr) {
        space_ = nullptr;
        return;
    }
    section_index(space);
    space_ = space;
}

std::uint64_t image_t::handle_section_end(const section_t* section) const {
    const std::size_t i = section_index(section);
    if (i >= original_sections_)
        return section->handle_size();
    const auto override = end_overrides_.find(i);
    if (override != end_overrides_.end())
        return override->second;
    const pe::section_header_t& sh = headers_.sections[i];
    return sh.virtual_size != 0 ? sh.virtual_size : sh.size_of_raw_data;
}

std::uint64_t image_t::handle_section_limit(const section_t* section) const {
    const std::size_t i = section_index(section);
    if (i >= original_sections_)
        return section->handle_size();
    std::uint64_t limit = headers_.sections[i].size_of_raw_data;
    if (i + 1 < sections_.size()) {
        const std::uint64_t start = section->handle_addr() - handle_image_base();
        const std::uint64_t next = sections_[i + 1]->handle_addr() - handle_image_base();
        if (next > start)
            limit = std::min(limit, next - start);
    }
    return limit;
}

bool image_t::has_pending_edits() const {
    if (sections_.size() != original_sections_ || space_ != nullptr || !end_overrides_.empty() ||
        !tls_callbacks_.empty() || resources_changed_ || !fixups_.empty())
        return true;
    for (const feature_slot_t& slot : features_)
        if (slot.routine != nullptr)
            return true;
    for (const auto& fn : functions_)
        if (fn->handle_is_new() || fn->handle_is_modified())
            return true;
    // Imports and exports added by hand are not written to the file, so growing would drop them.
    if (pe::read_imports(headers_, file_).size() != imports_.size())
        return true;
    return pe::read_exports(headers_, file_).size() != exports_.size();
}

void image_t::handle_grow_section(section_t* section, std::uint64_t new_size) {
    const std::size_t index = section_index(section);
    if (index >= original_sections_)
        throw error_t("only a section from the input file can grow; a section you added has a fixed size");
    if (has_pending_edits())
        throw error_t("grow the sections before any other edit: save the image and load it again");

    std::vector<switch_table_t> tables;
    for (const function_t* fn : handle_functions())
        tables.insert(tables.end(), fn->handle_switch_tables().begin(), fn->handle_switch_tables().end());
    rebase::address_move_t move;
    const std::vector<std::uint8_t> grown = rebase::grow_section(file_, headers_, index, new_size, tables, move);

    // Everything is computed before the image is replaced, so a failure leaves it as it was.
    std::unique_ptr<image_t> fresh = disassemble(std::span<const std::uint8_t>(grown));
    const std::vector<marker_site_t> markers = marker_sites_;
    std::vector<rebase::address_move_t> moves = address_moves_;
    moves.push_back(std::move(move));
    *this = std::move(*fresh);
    address_moves_ = std::move(moves);

    // A marker follows its bytes. A marker whose bytes no longer lie in a function is dropped.
    for (const marker_site_t& m : markers) {
        const std::uint64_t addr = handle_new_address(m.addr);
        for (function_t* fn : handle_functions())
            if (fn->handle_addr() <= addr && addr < fn->handle_addr() + fn->handle_size())
                handle_add_marker_site(marker_site_t{m.name, fn, addr, m.size});
    }
}

std::uint64_t image_t::handle_new_address(std::uint64_t address) const {
    const std::uint64_t base = handle_image_base();
    if (address < base)
        return address;
    std::uint64_t rva = address - base;
    for (const rebase::address_move_t& move : address_moves_)
        rva = rebase::map_rva(move, rva);
    return base + rva;
}

std::uint64_t image_t::handle_extend_section(section_t* section, std::span<const std::uint8_t> bytes) {
    const std::size_t i = section_index(section);
    if (i >= original_sections_)
        throw error_t("'" + std::string(section->handle_name()) +
                      "' is a section you added, so its size is fixed. Use handle_set_bytes to rewrite it");
    const std::uint64_t end = handle_section_end(section);
    const std::uint64_t limit = handle_section_limit(section);
    const std::uint64_t room = limit > end ? limit - end : 0;
    if (bytes.size() > room)
        throw error_t("section '" + std::string(section->handle_name()) + "' has room for " + std::to_string(room) +
                      " more bytes, but " + std::to_string(bytes.size()) + " were given");
    section->handle_write_at(end, bytes);
    end_overrides_[i] = end + bytes.size();
    return section->handle_addr() + end;
}

section_t* image_t::handle_add_section(std::string_view name, std::span<const std::uint8_t> bytes,
                                       section_flags_t flags) {
    if (name.empty() || name.size() > 8)
        throw error_t("section names must be 1 to 8 characters");
    const std::uint64_t base = handle_image_base();
    std::uint64_t end = 0;
    for (const auto& s : sections_)
        end = std::max<std::uint64_t>(end, s->handle_addr() - base + s->handle_size());
    const std::uint64_t rva = align_up(end, headers_.optional.section_alignment);
    return handle_load_section(std::string(name), base + rva, std::vector<std::uint8_t>(bytes.begin(), bytes.end()),
                               flags);
}

section_t* image_t::handle_load_section(std::string name, std::uint64_t addr, std::vector<std::uint8_t> bytes,
                                        section_flags_t flags) {
    sections_.push_back(std::make_unique<section_t>(std::move(name), addr, std::move(bytes), flags));
    return sections_.back().get();
}

function_t* image_t::handle_load_function(std::uint64_t addr, std::uint64_t size, std::string name) {
    functions_.push_back(std::make_unique<function_t>(this, addr, size, std::move(name)));
    return functions_.back().get();
}

function_t* image_t::handle_add_function(std::string_view name, const std::function<void(emitter_t*)>& emit) {
    functions_.push_back(std::make_unique<function_t>(this, 0, 0, std::string(name)));
    function_t* fn = functions_.back().get();
    fn->handle_mark_new();
    try {
        fn->handle_new_block(emit);
    } catch (...) {
        functions_.pop_back();
        throw;
    }
    return fn;
}

void image_t::handle_add_fixup(fixup_type_t kind, std::uint64_t site, target_t target) {
    if (kind != fixup_type_t::abs64 && kind != fixup_type_t::abs32)
        throw error_t("only absolute fix-ups are supported on data");
    fixups_.push_back(data_fixup_t{site, kind, target});
}

feature_t image_t::handle_define_feature(std::string_view name, std::function<void(emitter_t*)> default_fn) {
    if (!default_fn)
        throw error_t("a feature needs a default implementation");
    features_.push_back(feature_slot_t{std::string(name), std::move(default_fn), nullptr});
    return static_cast<feature_t>(features_.size() - 1);
}

function_t* image_t::handle_add_feature(std::string_view name, const std::function<void(emitter_t*)>& fn) {
    return handle_add_function(name, fn);
}

void image_t::handle_override(feature_t slot, const std::function<void(emitter_t*)>& fn) {
    if (!fn)
        throw error_t("an override needs an implementation");
    feature_slot_t& s = slot_of(features_, slot);
    s.implementation = fn;
    if (s.routine != nullptr)
        s.routine->handle_replace_body(fn);
}

function_t* image_t::handle_feature_routine(feature_t slot) {
    feature_slot_t& s = slot_of(features_, slot);
    if (s.routine == nullptr)
        s.routine = handle_add_function(s.name, s.implementation);
    return s.routine;
}

void image_t::handle_add_tls_callback(const std::function<void(emitter_t*)>& emit) {
    tls_callbacks_.push_back(handle_add_function("tls_callback_" + std::to_string(tls_callbacks_.size()), emit));
}

import_t* image_t::handle_add_import(import_t import) {
    imports_.push_back(std::make_unique<import_t>(std::move(import)));
    return imports_.back().get();
}

export_t* image_t::handle_add_export(export_t exported) {
    exports_.push_back(std::make_unique<export_t>(std::move(exported)));
    return exports_.back().get();
}

label_t* image_t::handle_new_label() {
    labels_.push_back(std::make_unique<label_t>());
    return labels_.back().get();
}

std::vector<std::uint8_t> image_t::handle_to_bytes() const {
    return build_output(*this);
}

void image_t::handle_save(const std::filesystem::path& path) const {
    const std::vector<std::uint8_t> bytes = handle_to_bytes();
    std::filesystem::path temp = path;
    temp += ".twilight-tmp";
    try {
        utils::write_file(temp, bytes);
    } catch (const std::system_error& e) {
        std::error_code ignored;
        std::filesystem::remove(temp, ignored);
        throw io_error_t("cannot write " + temp.string() + ": " + e.what());
    }
    std::error_code ec;
    std::filesystem::rename(temp, path, ec);
    if (ec) {
        std::error_code ignored;
        std::filesystem::remove(temp, ignored);
        throw io_error_t("cannot replace " + path.string() + ": " + ec.message());
    }
}

}
