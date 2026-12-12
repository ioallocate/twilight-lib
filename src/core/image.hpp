#pragma once

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "core/layout/item.hpp"
#include "core/layout/label.hpp"
#include "core/layout/types.hpp"
#include "core/model/export.hpp"
#include "core/model/function.hpp"
#include "core/model/import.hpp"
#include "core/model/resource.hpp"
#include "core/model/section.hpp"
#include "core/pe/directories.hpp"
#include "core/pe/enums.hpp"
#include "core/pe/structs.hpp"
#include "core/runtime/api_types.hpp"
#include "core/runtime/feature.hpp"
#include "core/rebase/grow.hpp"
#include "core/runtime/feature_types.hpp"

namespace twilight {

class emitter_t;

struct marker_site_t {
    std::string name;
    function_t* fn = nullptr;
    std::uint64_t addr = 0;
    std::uint64_t size = 0;
};

struct data_fixup_t {
    std::uint64_t site;
    fixup_type_t kind;
    target_t target;
};

class image_t {
public:
    image_t(pe::file_t headers, std::vector<std::uint8_t> file);

    const pe::file_t& handle_headers() const noexcept { return headers_; }
    const std::vector<std::uint8_t>& handle_file() const noexcept { return file_; }
    std::uint64_t handle_image_base() const noexcept { return headers_.optional.image_base; }
    std::uint64_t handle_entry_point() const noexcept;
    std::optional<pe::data_directory_t> handle_directory(pe::directory_type_t type) const;
    bool handle_has_control_flow_guard() const;

    std::vector<function_t*> handle_functions() const;
    function_t* handle_function_at(std::uint64_t addr) const;
    void handle_add_marker_site(marker_site_t site);
    const std::vector<marker_site_t>& handle_marker_sites() const noexcept { return marker_sites_; }
    function_t* handle_marked(std::string_view name) const;
    section_t* handle_section(std::string_view name) const;
    section_t* handle_section_at(std::uint64_t addr) const;
    std::vector<section_t*> handle_sections() const;
    std::size_t handle_original_section_count() const noexcept { return original_sections_; }
    std::vector<import_t*> handle_imports() const;
    std::vector<export_t*> handle_exports() const;
    std::span<const std::uint8_t> handle_readable(std::uint64_t addr) const;
    const std::vector<resource_t>& handle_resources();
    const resource_t* handle_find_resource(const resource_id_t& type, const resource_id_t& name,
                                           std::optional<std::uint16_t> language = std::nullopt);
    void handle_set_resource(const resource_id_t& type, const resource_id_t& name, std::span<const std::uint8_t> data,
                             std::uint16_t language = 0, std::uint32_t code_page = 0);
    bool handle_remove_resource(const resource_id_t& type, const resource_id_t& name,
                                std::optional<std::uint16_t> language = std::nullopt);
    const std::vector<resource_t>* handle_resource_changes() const noexcept;

    section_t* handle_add_section(std::string_view name, std::span<const std::uint8_t> bytes, section_flags_t flags);

    // The section the save writes into: the bodies of new and replaced functions, the TLS block, the
    // resource tree, and the relocation and unwind tables. It can be a section you added, which is written
    // from its start, or a section from the input file, which is written after its data. Save never creates
    // a section of its own. nullptr clears it.
    void handle_set_space(section_t* space);
    section_t* handle_space() const noexcept { return space_; }

    // The end of a section's data, as an offset from its start. For a section you added, the size.
    // For a section from the input file, the end of its virtual data.
    std::uint64_t handle_section_end(const section_t* section) const;
    // The offset from a section's start up to which it may hold data. For a section from the input file,
    // that is its raw data, cut short where the next section begins. For a section you added, its size.
    std::uint64_t handle_section_limit(const section_t* section) const;
    // Inserts bytes at the end of a section from the input file, growing it into its room. Returns their
    // address. Only input sections can grow, and only within handle_section_limit.
    std::uint64_t handle_extend_section(section_t* section, std::span<const std::uint8_t> bytes);

    // Grows a section from the input file to `new_size` bytes of virtual data. The zeros go after its raw data,
    // and everything that follows moves: later sections, every table and address that refers to them, the code
    // that refers to them, and the jump tables. The image is then analysed again, so its functions, exports,
    // imports and markers are at their new addresses. Only the image as loaded can grow: an image with edits
    // throws error_t, and so does a section you added. Sections, functions and addresses handed out before the
    // call are no longer valid; look them up again, or convert an address with handle_new_address.
    void handle_grow_section(section_t* section, std::uint64_t new_size);
    // The address an address from before the grows has now, after every grow so far. An address that is not in
    // a section is moved with the nearest section before it.
    std::uint64_t handle_new_address(std::uint64_t address) const;

    function_t* handle_add_function(std::string_view name, const std::function<void(emitter_t*)>& emit);
    void handle_add_fixup(fixup_type_t kind, std::uint64_t site, target_t target);
    feature_t handle_define_feature(std::string_view name, std::function<void(emitter_t*)> default_fn);
    function_t* handle_add_feature(std::string_view name, const std::function<void(emitter_t*)>& fn);
    void handle_override(feature_t slot, const std::function<void(emitter_t*)>& fn);
    function_t* handle_feature_routine(feature_t slot);
    void handle_add_tls_callback(const std::function<void(emitter_t*)>& emit);
    std::vector<function_t*> handle_tls_callbacks() const { return tls_callbacks_; }
    const std::vector<data_fixup_t>& handle_fixups() const noexcept { return fixups_; }

    std::vector<std::uint8_t> handle_to_bytes() const;
    void handle_save(const std::filesystem::path& path) const;

    section_t* handle_load_section(std::string name, std::uint64_t addr, std::vector<std::uint8_t> bytes,
                                   section_flags_t flags);
    function_t* handle_load_function(std::uint64_t addr, std::uint64_t size, std::string name);
    import_t* handle_add_import(import_t import);
    export_t* handle_add_export(export_t exported);
    label_t* handle_new_label();

private:
    std::vector<resource_t>& resource_items();
    pe::file_t headers_;
    std::vector<std::uint8_t> file_;
    std::size_t original_sections_ = 0;
    section_t* space_ = nullptr;
    std::map<std::size_t, std::uint64_t> end_overrides_;
    std::size_t section_index(const section_t* section) const;
    bool has_pending_edits() const;
    std::vector<rebase::address_move_t> address_moves_;
    std::vector<std::unique_ptr<section_t>> sections_;
    std::vector<std::unique_ptr<function_t>> functions_;
    std::vector<std::unique_ptr<import_t>> imports_;
    std::vector<std::unique_ptr<export_t>> exports_;
    std::vector<std::unique_ptr<label_t>> labels_;
    std::vector<data_fixup_t> fixups_;
    std::vector<feature_slot_t> features_;
    std::vector<function_t*> tls_callbacks_;
    std::vector<marker_site_t> marker_sites_;
    std::optional<std::vector<resource_t>> resources_;
    bool resources_changed_ = false;
};

}
