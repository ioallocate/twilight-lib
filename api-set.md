# twilight API set

This document covers the public API of twilight-lib as it is in the source now. It lists every function, method and type declared in the public headers under `core/`, `hash/` and `utils/`, with its signature, what it does, and an example. Networking is not included.

All names are in the `twilight` namespace unless a section says otherwise.

## Conventions

- **Handles.** Methods named `handle_*` operate on handles to library objects: functions, blocks, instructions, sections, labels and so on.
- **Edits and stale handles.** Every edit to a function, such as an insert, replace, remove or split, commits the function and bumps its generation. Blocks and instructions obtained before the edit become stale. Using a stale handle throws `stale_handle_error_t`. After an edit, query the function again for its blocks and instructions.
- **Raw versus committed operations.** Methods that add items without committing (`handle_add_block`, `handle_append(instruction_t*)`, and similar) are low-level. Methods that take an emit callback commit the change.
- **Errors.** Every library error derives from `error_t`. See [Errors](#errors).

## Contents

1. [Version and credits](#version-and-credits)
2. [Loading a file](#loading-a-file)
3. [Image (`image_t`)](#image-image_t)
4. [Functions (`function_t`)](#functions-function_t)
5. [Basic blocks (`basic_block_t`)](#basic-blocks-basic_block_t)
6. [Instructions (`instruction_t`)](#instructions-instruction_t)
7. [Sections (`section_t`)](#sections-section_t)
8. [Imports and exports](#imports-and-exports)
9. [Terminators (`terminator_t`)](#terminators-terminator_t)
10. [Labels, items and targets](#labels-items-and-targets)
11. [Layout (`layout_t`)](#layout-layout_t)
12. [Emitter (`emitter_t`)](#emitter-emitter_t)
13. [Runtime: API, features and TLS](#runtime-api-features-and-tls)
14. [Codec, operands and registers](#codec-operands-and-registers)
15. [Analysis](#analysis)
16. [Unwind data](#unwind-data)
17. [PE format](#pe-format)
18. [Output](#output)
19. [Hashes](#hashes)
20. [Utilities](#utilities)
21. [Symbols](#symbols)
22. [Errors](#errors)

## Version and credits

Declared in `core/twilight.hpp`.

### `version`
```cpp
inline constexpr const char* version() noexcept;
```
Returns the library version string.
```cpp
std::printf("twilight %s\n", twilight::version());
```

### `author`
```cpp
inline constexpr const char* author() noexcept;
```
Returns the author's handle.
```cpp
std::printf("%s\n", twilight::author());
```

### `credit_and_love`
```cpp
inline constexpr const char* credit_and_love() noexcept;
```
Returns the credits string.
```cpp
std::printf("%s\n", twilight::credit_and_love());
```

## Loading a file

Declared in `core/disassembler.hpp`.

### `marker_pattern_t`
```cpp
struct marker_pattern_t {
    std::string name;
    std::string pattern;
};
```
A name and a byte pattern to search for in the executable code. The pattern is hex bytes separated by spaces, and `??` matches any byte, for example `48 B8 ?? ?? ?? ?? ?? ?? ?? ?? 48 89 05 ?? ?? ?? ??`.

### `load_options_t`
```cpp
struct load_options_t {
    std::vector<marker_pattern_t> markers;
    std::optional<std::filesystem::path> pdb;
};
```
Options for loading a file. `markers` lists the patterns to search for. `pdb` names the PDB that supplies bounds for functions without unwind data. When `pdb` is empty, the PDB the image names is used, found next to the image.

### `disassemble` (path)
```cpp
std::unique_ptr<image_t> disassemble(const std::filesystem::path& path);
```
Loads and disassembles a PE file. Throws `pe::parse_error_t` if the headers are malformed, or `error_t` if the file cannot be read. A single function that cannot be analysed does not stop the load. It is skipped: it keeps no blocks, and `handle_is_skipped` reports it along with the reason.
```cpp
auto image = twilight::disassemble(std::filesystem::path("target.exe"));
```

### `disassemble` (path, options)
```cpp
std::unique_ptr<image_t> disassemble(const std::filesystem::path& path, const load_options_t& options);
```
Loads a file and searches for the registered marker patterns. Each match that starts an instruction in a known function becomes a marker site, recorded with `image_t::handle_add_marker_site`. Throws `error_t` if a pattern is malformed, if a registered name has no match, or if a match is in a function with no unwind data and no PDB gives its bounds.
```cpp
twilight::load_options_t options;
options.markers = {{"add", "48 B8 ?? ?? ?? ?? ?? ?? ?? ?? 48 89 05 ?? ?? ?? ??"}};
auto image = twilight::disassemble(std::filesystem::path("target.exe"), options);
```

### `disassemble` (bytes)
```cpp
std::unique_ptr<image_t> disassemble(std::span<const std::uint8_t> bytes);
```
Disassembles a PE file held in memory. Marker options are not available for in-memory input.
```cpp
auto image = twilight::disassemble(file_bytes);
```

## Image (`image_t`)

Declared in `core/image.hpp`. An `image_t` holds the file, its sections, functions, imports, exports and the emitted additions. Obtain one from `disassemble`.

### `image_t` constructor
```cpp
image_t(pe::file_t headers, std::vector<std::uint8_t> file);
```
Builds an image from parsed headers and the file bytes. Callers normally use `disassemble` instead.

### `handle_headers`
```cpp
const pe::file_t& handle_headers() const noexcept;
```
Returns the parsed headers, including the section table and data directories.
```cpp
const auto& headers = image->handle_headers();
```

### `handle_file`
```cpp
const std::vector<std::uint8_t>& handle_file() const noexcept;
```
Returns the original file bytes.
```cpp
const auto& bytes = image->handle_file();
```

### `handle_image_base`
```cpp
std::uint64_t handle_image_base() const noexcept;
```
Returns the preferred image base address.
```cpp
const auto base = image->handle_image_base();
```

### `handle_entry_point`
```cpp
std::uint64_t handle_entry_point() const noexcept;
```
Returns the absolute address of the entry point.
```cpp
const auto entry = image->handle_entry_point();
```

### `handle_directory`
```cpp
std::optional<pe::data_directory_t> handle_directory(pe::directory_type_t type) const;
```
Returns the data directory of the given type, or an empty optional if the image has none.
```cpp
auto tls = image->handle_directory(twilight::pe::directory_type_t::tls);
```

### `handle_has_control_flow_guard`
```cpp
bool handle_has_control_flow_guard() const;
```
Returns true if the image has Control Flow Guard tables or the Control Flow Guard flag. `handle_save` refuses such images.
```cpp
if (image->handle_has_control_flow_guard()) { /* the image cannot be saved */ }
```

### `handle_functions`
```cpp
std::vector<function_t*> handle_functions() const;
```
Returns every function: the discovered ones, plus those loaded or added. The pointers stay valid for the life of the image.
```cpp
for (auto* fn : image->handle_functions())
    std::printf("%s\n", std::string(fn->handle_name()).c_str());
```

### `handle_function_at`
```cpp
function_t* handle_function_at(std::uint64_t addr) const;
```
Returns the function that starts at `addr`, or `nullptr` if there is none.
```cpp
auto* fn = image->handle_function_at(entry);
```

### `handle_add_marker_site`
```cpp
void handle_add_marker_site(marker_site_t site);
```
Records a marker site. `disassemble` calls this for each match of a registered pattern. Calling it directly records a site yourself.
```cpp
image->handle_add_marker_site(twilight::marker_site_t{"add", fn, addr, 17});
```

### `handle_marker_sites`
```cpp
const std::vector<marker_site_t>& handle_marker_sites() const noexcept;
```
Returns all recorded marker sites.
```cpp
for (const auto& site : image->handle_marker_sites())
    std::printf("%s at 0x%llx\n", site.name.c_str(), static_cast<unsigned long long>(site.addr));
```

### `handle_marked`
```cpp
function_t* handle_marked(std::string_view name) const;
```
Returns the function of the first marker site with the given name, or `nullptr`.
```cpp
auto* fn = image->handle_marked("add");
```

### `handle_section`
```cpp
section_t* handle_section(std::string_view name) const;
```
Returns the first section with the given name, or `nullptr`.
```cpp
auto* text = image->handle_section(".text");
```

### `handle_section_at`
```cpp
section_t* handle_section_at(std::uint64_t addr) const;
```
Returns the section that contains `addr`, or `nullptr`.
```cpp
auto* s = image->handle_section_at(entry);
```

### `handle_sections`
```cpp
std::vector<section_t*> handle_sections() const;
```
Returns every section: the input's sections followed by the ones added.
```cpp
for (auto* s : image->handle_sections()) { /* ... */ }
```

### `handle_original_section_count`
```cpp
std::size_t handle_original_section_count() const noexcept;
```
Returns the number of sections the input had. Sections after this index were added.
```cpp
const auto added = image->handle_sections().size() - image->handle_original_section_count();
```

### `handle_imports`
```cpp
std::vector<import_t*> handle_imports() const;
```
Returns the import records. `disassemble` fills them from the input's import table. The writer does not write imports back to the file (see `handle_add_import`).
```cpp
for (auto* imp : image->handle_imports())
    std::printf("%s!%s\n", std::string(imp->handle_module()).c_str(), std::string(imp->handle_name()).c_str());
```

### `handle_exports`
```cpp
std::vector<export_t*> handle_exports() const;
```
Returns the export records from the input's export table. The writer does not write exports back to the file.
```cpp
for (auto* ex : image->handle_exports())
    std::printf("%s\n", std::string(ex->handle_name()).c_str());
```

### `handle_readable`
```cpp
std::span<const std::uint8_t> handle_readable(std::uint64_t addr) const;
```
Returns the bytes from `addr` to the end of its section. Throws `error_t` if no section maps `addr`.
```cpp
const auto bytes = image->handle_readable(fn->handle_addr());
```

### `handle_add_section`
```cpp
section_t* handle_add_section(std::string_view name, std::span<const std::uint8_t> bytes, section_flags_t flags);
```
Adds a section at the next section-aligned address after the existing sections. The name must be 1 to 8 characters. The bytes are copied, and the section is written when the image is saved. Only you add sections: save never creates one.
```cpp
const std::vector<std::uint8_t> data(64, 0);
auto* s = image->handle_add_section(".data2", data,
    twilight::section_flags_t::read | twilight::section_flags_t::write);
```

### `handle_set_space`
```cpp
void handle_set_space(section_t* space);
```
Sets the section that save writes into. Save puts everything it adds into this section, in this order: the TLS block, the resource tree, the bodies of new and replaced functions, then the relocation and unwind tables. The library never picks a section itself, and it writes nowhere else.

The space can be a section you added with `handle_add_section`. Then the bytes are written from its start, and its size is yours to choose. It can also be a section from the input file. Then the bytes are written after the section's data, into its room (see `handle_section_limit`). Either way the section must be readable, executable if functions go in it, and writable if there is a TLS callback. Save throws `error_t` and writes nothing if the space is missing, too small, or lacks one of those flags. The message gives the room or size needed. Pass `nullptr` to clear it.
```cpp
auto* space = image->handle_add_section(".hspace", std::vector<std::uint8_t>(4096, 0),
    twilight::section_flags_t::read | twilight::section_flags_t::write | twilight::section_flags_t::execute);
image->handle_set_space(space);
```

### `handle_section_end`
```cpp
std::uint64_t handle_section_end(const section_t* section) const;
```
Returns the end of a section's data, as an offset from its start. For a section from the input file, this is its virtual data, which `handle_extend_section` grows. For a section you added, it is its size.
```cpp
auto end = image->handle_section_end(image->handle_section(".rdata"));
```

### `handle_section_limit`
```cpp
std::uint64_t handle_section_limit(const section_t* section) const;
```
Returns the offset from a section's start up to which it may hold data. For a section from the input file, that is its raw data in the file, cut short where the next section starts. The raw data is never moved, so nothing outside the section changes. For a section you added, it is its size. The room left is the limit minus the end.
```cpp
auto room = image->handle_section_limit(s) - image->handle_section_end(s);
```

### `handle_extend_section`
```cpp
std::uint64_t handle_extend_section(section_t* section, std::span<const std::uint8_t> bytes);
```
Inserts bytes at the end of a section from the input file, growing it into its room. Returns the address of the new bytes. Throws `error_t`, and changes nothing, if the section is one you added, or if the bytes do not fit in the room. Bytes cannot be inserted in the middle of a section: that would move every address after them.
```cpp
const std::vector<std::uint8_t> note = {'o', 'k', 0};
auto at = image->handle_extend_section(image->handle_section(".rdata"), note);
```

### `handle_space`
```cpp
section_t* handle_space() const noexcept;
```
Returns the section set by `handle_set_space`, or `nullptr`.

### `handle_grow_section`
```cpp
void handle_grow_section(section_t* section, std::uint64_t new_size);
```
Grows a section from the input file to `new_size` bytes of virtual data. The new bytes are zeros, and they go after the section's raw data, which grows to match the file alignment. Everything that comes after moves: later sections (by the change in their aligned start, and their raw pointers by the change in raw size), every table that holds an RVA or a file offset, the code that refers to a moved address, the jump tables, and the absolute addresses in the relocation table.

The image is analysed again afterwards, so its functions, exports, imports and marker sites are at their new addresses. Sections, functions and addresses that were held before the call are no longer valid. Look them up again, or convert an old address with `handle_new_address`.

Throws `error_t`, and leaves the image unchanged, when:
- the section was added with `handle_add_section`, or the new size is not larger than the current one;
- the image has any edit, such as a new or replaced function, an added section, a TLS callback, a resource change, a space, an added import or export, or a fix-up. Grow before you edit, then save;
- the image has no base relocations, which the rebase needs for absolute addresses;
- it has managed code, a delay import with absolute addresses, or an exception handler other than `__C_specific_handler`. Those cannot be rebased yet;
- the relocation table would grow, or a short branch no longer reaches its target. Branch relaxation is not supported yet.

Code is found by decoding every executable section in order, so code that is not in a function the library knows, such as a leaf function without a PDB, is still patched for its RIP-relative operands and branches. Its jump tables are not. Only the jump tables the analysis found are rebased.
```cpp
auto* text = image->handle_section(".text");
image->handle_grow_section(text, text->handle_size() + 0x1000);
auto* moved = image->handle_new_address(old_address);
```

### `handle_new_address`
```cpp
std::uint64_t handle_new_address(std::uint64_t address) const;
```
Returns where an address from before every grow so far is now. An address outside every section moves with the nearest section before it. A marker site whose bytes no longer lie in a function is dropped by a grow.
```cpp
auto now = image->handle_new_address(export_addr);
```

### `handle_add_function`
```cpp
function_t* handle_add_function(std::string_view name, const std::function<void(emitter_t*)>& emit);
```
Adds a new function. The `emit` callback writes its body right away. The body is placed in the space at save, so set one with `handle_set_space` first. Throws if `emit` throws; the function is then removed.
```cpp
auto* f = image->handle_add_function("interp", [](twilight::emitter_t* e) { e->handle_ret(); });
```

### `handle_add_fixup`
```cpp
void handle_add_fixup(fixup_type_t kind, std::uint64_t site, target_t target);
```
Records an absolute fix-up on data: at save, the 32-bit or 64-bit value at `site` is set to the address of `target`. Only `fixup_type_t::abs32` and `abs64` are accepted.
```cpp
image->handle_add_fixup(twilight::fixup_type_t::abs64, slot_addr,
    twilight::target_t{twilight::target_kind_t::function, nullptr, fn, 0});
```

### `handle_define_feature`
```cpp
feature_t handle_define_feature(std::string_view name, std::function<void(emitter_t*)> default_fn);
```
Defines a feature slot with a default implementation. Returns the slot. Throws if `default_fn` is empty.
```cpp
auto slot = image->handle_define_feature("greet", [](twilight::emitter_t* e) { e->handle_ret(); });
```

### `handle_add_feature`
```cpp
function_t* handle_add_feature(std::string_view name, const std::function<void(emitter_t*)>& fn);
```
Adds a function built from `fn` right away, independent of any slot. It behaves like `handle_add_function`.
```cpp
auto* f = image->handle_add_feature("helper", [](twilight::emitter_t* e) { e->handle_ret(); });
```

### `handle_override`
```cpp
void handle_override(feature_t slot, const std::function<void(emitter_t*)>& fn);
```
Replaces a feature's implementation. If the slot already has a routine, the routine's body is replaced too. Throws for an unknown slot or an empty `fn`.
```cpp
image->handle_override(slot, [](twilight::emitter_t* e) { e->handle_ret(); });
```

### `handle_feature_routine`
```cpp
function_t* handle_feature_routine(feature_t slot);
```
Returns the routine function for a slot, creating it from the current implementation on first use. Throws for an unknown slot.
```cpp
auto* routine = image->handle_feature_routine(twilight::feature_t::terminate);
```

### `handle_add_tls_callback`
```cpp
void handle_add_tls_callback(const std::function<void(emitter_t*)>& emit);
```
Adds a TLS callback. The callback body is written by `emit`. At save, the callback and the TLS block are written into the space set with `handle_set_space`, and the TLS directory points at them. The callbacks run before the entry point.
```cpp
image->handle_add_tls_callback([](twilight::emitter_t* e) { e->handle_ret(); });
```

### `handle_tls_callbacks`
```cpp
std::vector<function_t*> handle_tls_callbacks() const;
```
Returns the TLS callback functions added so far.
```cpp
const auto callbacks = image->handle_tls_callbacks();
```

### `handle_fixups`
```cpp
const std::vector<data_fixup_t>& handle_fixups() const noexcept;
```
Returns the recorded data fix-ups.
```cpp
for (const auto& fx : image->handle_fixups()) { /* fx.site, fx.kind, fx.target */ }
```

### `handle_to_bytes`
```cpp
std::vector<std::uint8_t> handle_to_bytes() const;
```
Builds the output file in memory without writing it. Throws `guard_error_t` for Control Flow Guard images.
```cpp
const auto out = image->handle_to_bytes();
```

### `handle_save`
```cpp
void handle_save(const std::filesystem::path& path) const;
```
Builds the output and writes it to `path`. The bytes go to a temporary file `path.twilight-tmp` first, which is then renamed over `path`, so a failed save leaves the target unchanged. Throws `io_error_t` on write or rename failure, and `guard_error_t` for Control Flow Guard images.

Save creates no section. Everything it adds goes into the space set with `handle_set_space`. It throws `error_t`, and writes nothing, when:
- the save needs space and none is set (the message says how many bytes are needed);
- the space is too small for what the save adds (the message gives the size needed);
- the space lacks a flag the save needs (readable, executable for functions, or writable for a TLS callback);
- the section table has no room for the sections you added, because the file's headers would have to move.
```cpp
image->handle_save(std::filesystem::path("target_out.exe"));
```

### `handle_load_section`
```cpp
section_t* handle_load_section(std::string name, std::uint64_t addr, std::vector<std::uint8_t> bytes, section_flags_t flags);
```
Adds a section at an explicit virtual address, without placement checks. Use it when you control the layout yourself.
```cpp
auto* s = image->handle_load_section(".raw", image->handle_image_base() + 0x9000, {0x90}, twilight::section_flags_t::read);
```

### `handle_load_function`
```cpp
function_t* handle_load_function(std::uint64_t addr, std::uint64_t size, std::string name);
```
Adds a function with known bounds. It has no blocks until you call `analysis::build_blocks`. Use it for functions the disassembler did not find, such as leaf functions with no unwind data.
```cpp
auto* fn = image->handle_load_function(export_addr, 9, "probe");
twilight::analysis::build_blocks(*image, *fn);
```

### `handle_add_import`
```cpp
import_t* handle_add_import(import_t import);
```
Records an import. `api_slot_address` uses the record to find the IAT slot for a runtime API. The writer does not write imports to the file, so the slot must already exist in the input.
```cpp
auto* imp = image->handle_add_import(twilight::import_t("KERNEL32.dll", "ExitProcess", 0, false, slot_va));
```

### `handle_add_export`
```cpp
export_t* handle_add_export(export_t exported);
```
Records an export. The writer does not write exports to the file.
```cpp
image->handle_add_export(twilight::export_t("probe", 1, fn->handle_addr()));
```

### `handle_new_label`
```cpp
label_t* handle_new_label();
```
Creates a label owned by the image. Labels are used to mark branch targets while emitting code.
```cpp
auto* loop = image->handle_new_label();
```
### `resource_type_t`
```cpp
enum class resource_type_t : std::uint16_t {
    cursor = 1, bitmap = 2, icon = 3, menu = 4, dialog = 5, string = 6,
    font_directory = 7, font = 8, accelerator = 9, raw_data = 10, message_table = 11,
    group_cursor = 12, group_icon = 14, version = 16, dialog_include = 17,
    plug_and_play = 19, vxd = 20, animated_cursor = 21, animated_icon = 22,
    html = 23, manifest = 24,
};
```
The standard resource types, with the IDs of the PE format. Declared in `model/resource.hpp`.
```cpp
const auto manifest = twilight::resource_type_t::manifest;
```

### `resource_id_t`
```cpp
class resource_id_t;
```
A resource type, name or language: either a numeric ID or a name. It converts implicitly from an integer, from `resource_type_t`, from a `const wchar_t*` and from a `std::wstring`. Names are stored in upper case, because the Windows loader looks names up in upper case, so `L"Zed"` reads back as `"ZED"`. An empty name throws `error_t`.
```cpp
const twilight::resource_id_t by_id(24);
const twilight::resource_id_t by_name(L"CONFIG");
```

#### `is_named`, `id`, `name`
```cpp
bool is_named() const noexcept;
std::uint16_t id() const noexcept;
const std::wstring& name() const noexcept;
```
`is_named` is true for a name. `id` returns the numeric ID, which is zero for a name. `name` returns the upper-case name, which is empty for an ID.
```cpp
if (by_name.is_named()) std::printf("%ls\n", by_name.name().c_str());
```

### `resource_t`
```cpp
struct resource_t {
    resource_id_t type;
    resource_id_t name;
    std::uint16_t language = 0;
    std::uint32_t code_page = 0;
    std::vector<std::uint8_t> data;
};
```
One resource: its type, its name or ID, its language (0 is neutral), its code page and its bytes. Declared in `model/resource.hpp`.

### `to_upper_case`
```cpp
std::wstring to_upper_case(std::wstring text);
```
Converts a name to upper case with the invariant locale's rules (`LCMapStringEx`). `resource_id_t` calls it for every name. Throws `error_t` if the conversion fails.
```cpp
const auto upper = twilight::to_upper_case(L"été");
```

### `compare_resource_ids`, `compare_resource_names`
```cpp
inline int compare_resource_ids(const resource_id_t& a, const resource_id_t& b) noexcept;
inline int compare_resource_names(const std::wstring& a, const std::wstring& b) noexcept;
```
Return -1, 0 or 1. Named IDs sort before numeric IDs, and names compare by code unit. This is the order a PE resource directory is stored in.
```cpp
if (twilight::compare_resource_ids(a, b) < 0) { /* a sorts first */ }
```

### `handle_resources`
```cpp
const std::vector<resource_t>& handle_resources();
```
Returns every resource of the file. The resource tree is parsed on first use, and a malformed resource directory throws `error_t` at that point. The reference is valid until the next `handle_set_resource` or `handle_remove_resource`.
```cpp
for (const auto& r : image->handle_resources()) { /* r.type, r.name, r.data */ }
```

### `handle_find_resource`
```cpp
const resource_t* handle_find_resource(const resource_id_t& type, const resource_id_t& name,
                                       std::optional<std::uint16_t> language = std::nullopt);
```
Returns the resource with the given type and name, or `nullptr`. Without a language, the first language found is returned. The pointer is valid until the next `handle_set_resource` or `handle_remove_resource`.
```cpp
if (const auto* r = image->handle_find_resource(twilight::resource_type_t::manifest, 1)) { /* r->data */ }
```

### `handle_set_resource`
```cpp
void handle_set_resource(const resource_id_t& type, const resource_id_t& name, std::span<const std::uint8_t> data,
                         std::uint16_t language = 0, std::uint32_t code_page = 0);
```
Sets the resource with the given type, name and language. An existing resource with the same three is replaced, and otherwise a new one is added. The data is copied. When the image is saved, the whole resource tree is written into the space set with `handle_set_space`, and the resource directory is pointed at it. No section is created. The original `.rsrc` bytes stay in the file, unused.
```cpp
const std::vector<std::uint8_t> config = {1, 2, 3};
image->handle_set_resource(twilight::resource_type_t::raw_data, L"CONFIG", config);
```

### `handle_remove_resource`
```cpp
bool handle_remove_resource(const resource_id_t& type, const resource_id_t& name,
                            std::optional<std::uint16_t> language = std::nullopt);
```
Removes the resource with the given type and name. Without a language, every language of that name is removed. Returns false if nothing matched. If the last resource is removed, the saved file's resource directory is cleared.
```cpp
image->handle_remove_resource(twilight::resource_type_t::raw_data, L"CONFIG");
```

### `handle_resource_changes`
```cpp
const std::vector<resource_t>* handle_resource_changes() const noexcept;
```
Internal. Returns the resource list if it has changed since the file was read, and `nullptr` otherwise. The save path uses it.

## Functions (`function_t`)

Declared in `model/function.hpp`. A function holds its blocks, instructions and the unwind frame.

### `function_t` constructor
```cpp
function_t(image_t* image, std::uint64_t addr, std::uint64_t size, std::string name);
```
Creates a function record. Use `image_t::handle_load_function` or `handle_add_function` instead.

### `handle_image`
```cpp
image_t* handle_image() const noexcept;
```
Returns the image the function belongs to.
```cpp
auto* image = fn->handle_image();
```

### `handle_addr`
```cpp
std::uint64_t handle_addr() const noexcept;
```
Returns the function's start address, or 0 for a function added with `handle_add_function`.
```cpp
const auto start = fn->handle_addr();
```

### `handle_size`
```cpp
std::uint64_t handle_size() const noexcept;
```
Returns the function's size in bytes in the input.
```cpp
const auto size = fn->handle_size();
```

### `handle_name`
```cpp
std::string_view handle_name() const noexcept;
```
Returns the function's name.
```cpp
std::printf("%s\n", std::string(fn->handle_name()).c_str());
```

### `handle_generation`
```cpp
std::uint64_t handle_generation() const noexcept;
```
Returns the current generation. It changes on every commit, which invalidates older handles.
```cpp
const auto gen = fn->handle_generation();
```

### `handle_entry_block`
```cpp
basic_block_t* handle_entry_block() const;
```
Returns the first block, or `nullptr` if the function has no blocks.
```cpp
auto* entry = fn->handle_entry_block();
```

### `handle_blocks`
```cpp
std::vector<basic_block_t*> handle_blocks() const;
```
Returns all blocks of the function.
```cpp
for (auto* bb : fn->handle_blocks()) { /* ... */ }
```

### `handle_instructions`
```cpp
std::vector<instruction_t*> handle_instructions() const;
```
Returns all instructions of the function, in block order.
```cpp
for (auto* insn : fn->handle_instructions())
    std::printf("%s\n", std::string(insn->handle_mnemonic()).c_str());
```

### `handle_has_unresolved_edges`
```cpp
bool handle_has_unresolved_edges() const noexcept;
```
Returns true if the function has control flow the library could not resolve. Liveness then treats every register as live.
```cpp
if (fn->handle_has_unresolved_edges()) { /* be conservative */ }
```

### `handle_mark_unresolved`
```cpp
void handle_mark_unresolved() noexcept;
```
Marks the function's control flow as unknown.
```cpp
fn->handle_mark_unresolved();
```

### `handle_is_skipped`
```cpp
bool handle_is_skipped() const noexcept;
```
Returns true if the function could not be analysed and was skipped. A skipped function keeps no blocks or instructions, and edits to it throw `error_t`. Causes: bytes that do not decode, an instruction that crosses the function's end or overlaps another, code that runs outside mapped memory, or a runtime function entry whose end is not after its begin. The rest of the image still loads.
```cpp
for (twilight::function_t* fn : image->handle_functions())
    if (fn->handle_is_skipped())
        std::cout << fn->handle_name() << ": " << fn->handle_skip_reason() << "\n";
```

### `handle_skip_reason`
```cpp
std::string_view handle_skip_reason() const noexcept;
```
Returns the reason a function was skipped, or an empty string if it was not.
```cpp
const auto why = fn->handle_skip_reason();
```

### `handle_mark_skipped`
```cpp
void handle_mark_skipped(std::string reason);
```
Marks the function as skipped with `reason`, and removes its blocks and instructions. The disassembler and `build_blocks` call it for you. Call it yourself only to take a function out of analysis.
```cpp
fn->handle_mark_skipped("not analysed");
```

### `handle_has_exception_handler`
```cpp
bool handle_has_exception_handler() const noexcept;
```
Returns true if the function has an exception handler or chained unwind entry.
```cpp
if (fn->handle_has_exception_handler()) { /* ... */ }
```

### `handle_mark_exception_handler`
```cpp
void handle_mark_exception_handler() noexcept;
```
Marks the function as having an exception handler. Liveness then treats its control flow as unknown.
```cpp
fn->handle_mark_exception_handler();
```

### `handle_liveness_cache`
```cpp
liveness_cache_t& handle_liveness_cache() const noexcept;
```
Returns the cache that liveness analysis fills. It is internal. Call `analysis::ensure_liveness` instead.
```cpp
twilight::analysis::ensure_liveness(*fn);
```

### `handle_is_new`
```cpp
bool handle_is_new() const noexcept;
```
Returns true for a function added with `handle_add_function`. New functions are placed in the space at save, and they get no trampoline.
```cpp
if (fn->handle_is_new()) { /* added by the protector */ }
```

### `handle_is_modified`
```cpp
bool handle_is_modified() const noexcept;
```
Returns true after the function's body was changed. A modified function gets a jump at its entry when the image is saved.
```cpp
if (fn->handle_is_modified()) { /* the entry is redirected */ }
```

### `handle_mark_new`
```cpp
void handle_mark_new() noexcept;
```
Marks the function as new. `handle_add_function` does this for you.
```cpp
fn->handle_mark_new();
```

### `handle_frame`
```cpp
std::optional<frame_t> handle_frame() const;
```
Returns the declared unwind frame, or an empty optional if none was set.
```cpp
if (auto frame = fn->handle_frame()) { /* ... */ }
```

### `handle_set_frame`
```cpp
void handle_set_frame(frame_t frame);
```
Declares the unwind frame of a function. The frame describes the pushed registers and the stack allocation, so the output gets correct unwind data.
```cpp
twilight::frame_t frame;
frame.pushed = {twilight::reg_t::rbp};
frame.stack_alloc = 128;
fn->handle_set_frame(frame);
```

### `handle_add_block`
```cpp
basic_block_t* handle_add_block();
```
Adds an empty block without committing. This is a low-level operation.
```cpp
auto* bb = fn->handle_add_block();
```

### `handle_add_instruction`
```cpp
instruction_t* handle_add_instruction(decoded_t decoded);
```
Creates an instruction handle from a decoded instruction, without placing it. Use `basic_block_t::handle_append` to place it.
```cpp
auto* insn = fn->handle_add_instruction(twilight::code::decode(bytes, addr));
```

### `handle_new_item`
```cpp
item_t* handle_new_item();
```
Creates a layout item. It is internal, and the emitter uses it.

### `handle_new_block`
```cpp
basic_block_t* handle_new_block(const std::function<void(emitter_t*)>& emit);
```
Creates a block whose contents `emit` writes, then commits the function. Returns the committed block.
```cpp
auto* bb = fn->handle_new_block([](twilight::emitter_t* e) { e->handle_nop(); });
```

### `handle_replace_body`
```cpp
void handle_replace_body(const std::function<void(emitter_t*)>& emit);
```
Replaces the whole body of the function with the code `emit` writes. The old blocks are retired, the generation changes, and the function is marked modified. At save, the new body is written into the space set with `handle_set_space`, and the original entry is redirected to it with a 5-byte jump, so the function must be at least 5 bytes long. Throws `error_t` if the function is skipped (`handle_is_skipped`).
```cpp
fn->handle_replace_body([](twilight::emitter_t* e) {
    e->handle_mov(twilight::operand_t(twilight::reg_t::rax), twilight::operand_t(std::int64_t(42)));
    e->handle_ret();
});
```

### `handle_insert_block_after`
```cpp
basic_block_t* handle_insert_block_after(const basic_block_t* after);
```
Inserts an empty block after `after` in the block list, without committing. Throws if `after` is not in this function.
```cpp
auto* nb = fn->handle_insert_block_after(entry);
```

### `handle_commit`
```cpp
std::map<const basic_block_t*, basic_block_t*> handle_commit();
```
Commits the function: it rebuilds blocks and instructions, bumps the generation and marks the function modified. Returns a map from old blocks to new blocks. Every edit calls this for you. Call it yourself only after raw changes.
```cpp
const auto mapped = fn->handle_commit();
```

## Basic blocks (`basic_block_t`)

Declared in `model/basic_block.hpp`. A block is a run of items ending in a terminator. Blocks are valid only while the function's generation is unchanged.

### `basic_block_t` constructor
```cpp
basic_block_t(function_t* function, std::uint64_t generation);
```
Creates a block. Blocks are created by the function, so callers normally do not construct them.

### `handle_function`
```cpp
function_t* handle_function() const noexcept;
```
Returns the function the block belongs to.
```cpp
auto* owner = bb->handle_function();
```

### `handle_addr`
```cpp
std::uint64_t handle_addr() const;
```
Returns the address of the block's first original instruction, or 0 if it has none.
```cpp
const auto start = bb->handle_addr();
```

### `handle_instructions`
```cpp
std::vector<instruction_t*> handle_instructions() const;
```
Returns the block's original instructions.
```cpp
for (auto* insn : bb->handle_instructions()) { /* ... */ }
```

### `handle_items`
```cpp
std::vector<item_t*> handle_items() const;
```
Returns all items of the block, including labels and emitted code.
```cpp
const auto items = bb->handle_items();
```

### `handle_terminator`
```cpp
terminator_t* handle_terminator();
const terminator_t* handle_terminator() const;
```
Returns the block's terminator for reading or changing.
```cpp
auto* term = bb->handle_terminator();
```

### `handle_successors`
```cpp
std::vector<basic_block_t*> handle_successors() const;
```
Returns the blocks this block can branch to, taken, fallthrough and target, skipping empty ones.
```cpp
for (auto* next : bb->handle_successors()) { /* ... */ }
```

### `handle_live_in`
```cpp
std::vector<reg_t> handle_live_in() const;
```
Returns the registers live on entry to the block.
```cpp
const auto live = bb->handle_live_in();
```

### `handle_live_out`
```cpp
std::vector<reg_t> handle_live_out() const;
```
Returns the registers live on exit from the block.
```cpp
const auto out = bb->handle_live_out();
```

### `handle_scratch_reg`
```cpp
reg_t handle_scratch_reg() const;
```
Returns a register that is free on entry to the block. It throws `error_t` if none is free.
```cpp
const auto scratch = bb->handle_scratch_reg();
```

### `handle_scratch_reg_except`
```cpp
reg_t handle_scratch_reg_except(reg_t excluded) const;
```
Like `handle_scratch_reg`, but never returns `excluded`.
```cpp
const auto r = bb->handle_scratch_reg_except(twilight::reg_t::rax);
```

### `handle_append` (instruction)
```cpp
void handle_append(instruction_t* instruction);
```
Appends an existing instruction without committing. Low-level.
```cpp
bb->handle_append(insn);
```

### `handle_append_item`
```cpp
void handle_append_item(item_t* item);
```
Appends a layout item without committing. Low-level.
```cpp
bb->handle_append_item(item);
```

### `handle_insert_item`
```cpp
void handle_insert_item(std::size_t index, item_t* item);
```
Inserts a layout item at `index` without committing. Low-level.
```cpp
bb->handle_insert_item(0, item);
```

### `handle_insert_front`
```cpp
void handle_insert_front(const std::function<void(emitter_t*)>& emit);
```
Emits code at the start of the block, then commits.
```cpp
bb->handle_insert_front([](twilight::emitter_t* e) { e->handle_nop(); });
```

### `handle_insert_back`
```cpp
void handle_insert_back(const std::function<void(emitter_t*)>& emit);
```
Emits code at the end of the block, before the terminator, then commits.
```cpp
bb->handle_insert_back([](twilight::emitter_t* e) { e->handle_nop(); });
```

### `handle_append` (emit)
```cpp
void handle_append(const std::function<void(emitter_t*)>& emit);
```
Same as `handle_insert_back`.
```cpp
bb->handle_append([](twilight::emitter_t* e) { e->handle_nop(); });
```

### `handle_insert_before`
```cpp
void handle_insert_before(instruction_t* at, const std::function<void(emitter_t*)>& emit);
```
Emits code before instruction `at`, then commits. Throws if `at` is not in this block.
```cpp
bb->handle_insert_before(insn, [](twilight::emitter_t* e) { e->handle_nop(); });
```

### `handle_insert_after`
```cpp
void handle_insert_after(instruction_t* at, const std::function<void(emitter_t*)>& emit);
```
Emits code after instruction `at`, then commits.
```cpp
bb->handle_insert_after(insn, [](twilight::emitter_t* e) { e->handle_nop(); });
```

### `handle_replace`
```cpp
void handle_replace(instruction_t* at, const std::function<void(emitter_t*)>& emit);
```
Replaces instruction `at` with the code `emit` writes, then commits.
```cpp
bb->handle_replace(insn, [](twilight::emitter_t* e) { e->handle_nop(); });
```

### `handle_remove`
```cpp
void handle_remove(instruction_t* at);
```
Removes instruction `at`, then commits.
```cpp
bb->handle_remove(insn);
```

### `handle_replace_terminator`
```cpp
void handle_replace_terminator(const std::function<void(emitter_t*)>& emit);
```
Replaces the block's last original instruction with the code `emit` writes, then commits. Throws if the block has no instruction.
```cpp
bb->handle_replace_terminator([](twilight::emitter_t* e) { e->handle_ret(); });
```

### `handle_split_before`
```cpp
basic_block_t* handle_split_before(instruction_t* at);
```
Splits the block before `at`. The instructions from `at` on move to a new block, which is returned. The first block falls through to it. Commits.
```cpp
auto* tail = bb->handle_split_before(insn);
```

## Instructions (`instruction_t`)

Declared in `model/instruction.hpp`. An instruction holds its decoded form. Its methods check the generation, so they throw `stale_handle_error_t` after an edit.

### `instruction_t` constructor
```cpp
instruction_t(function_t* function, decoded_t decoded);
```
Creates an instruction handle. Use `function_t::handle_add_instruction`.

### `handle_addr`
```cpp
std::uint64_t handle_addr() const;
```
Returns the instruction's address in the input.
```cpp
const auto addr = insn->handle_addr();
```

### `handle_length`
```cpp
std::size_t handle_length() const;
```
Returns the instruction's length in bytes.
```cpp
const auto len = insn->handle_length();
```

### `handle_bytes`
```cpp
std::span<const std::uint8_t> handle_bytes() const;
```
Returns the instruction's bytes.
```cpp
const auto bytes = insn->handle_bytes();
```

### `handle_decoded`
```cpp
decoded_t handle_decoded() const;
```
Returns a copy of the decoded form: address, bytes, mnemonic and info.
```cpp
const auto d = insn->handle_decoded();
```

### `handle_block`
```cpp
basic_block_t* handle_block() const;
```
Returns the block that holds the instruction.
```cpp
auto* owner = insn->handle_block();
```

### `handle_function`
```cpp
function_t* handle_function() const noexcept;
```
Returns the function the instruction belongs to.
```cpp
auto* owner = insn->handle_function();
```

### `handle_mnemonic`
```cpp
std::string_view handle_mnemonic() const;
```
Returns the mnemonic, such as `"mov"`.
```cpp
if (insn->handle_mnemonic() == "ret") { /* ... */ }
```

### `handle_is_add`
```cpp
bool handle_is_add() const;
```
Returns true if the mnemonic is `add`.
```cpp
if (insn->handle_is_add()) { /* ... */ }
```

### `handle_is_xor`
```cpp
bool handle_is_xor() const;
```
Returns true if the mnemonic is `xor`.
```cpp
if (insn->handle_is_xor()) { /* ... */ }
```

### `handle_is_mov_imm`
```cpp
bool handle_is_mov_imm() const;
```
Returns true for a `mov` whose second operand is an immediate.
```cpp
if (insn->handle_is_mov_imm()) { /* ... */ }
```

### `handle_info`
```cpp
const insn_info_t& handle_info() const;
```
Returns the decoded information: branch type, target, operands and register effects.
```cpp
const auto& info = insn->handle_info();
```

### `handle_operand_count`
```cpp
std::size_t handle_operand_count() const;
```
Returns the number of operands.
```cpp
const auto n = insn->handle_operand_count();
```

### `handle_operand`
```cpp
const operand_t* handle_operand(std::size_t index) const;
```
Returns operand `index`, or `nullptr` if the index is out of range.
```cpp
if (const auto* op = insn->handle_operand(0); op && op->handle_is_register()) { /* ... */ }
```

### `handle_dead_registers`
```cpp
std::vector<reg_t> handle_dead_registers() const;
```
Returns the registers that are dead just before this instruction, so injected code may overwrite them. `rsp` is never listed.
```cpp
const auto dead = insn->handle_dead_registers();
```

### `handle_flags_live`
```cpp
bool handle_flags_live() const;
```
Returns true if the flags are needed just before this instruction.
```cpp
if (!insn->handle_flags_live()) { /* safe to change flags here */ }
```

### `handle_assign_block`
```cpp
void handle_assign_block(basic_block_t* block) noexcept;
```
Records the block that holds the instruction. It is internal.

## Sections (`section_t`)

Declared in `model/section.hpp`.

### `section_t` constructor
```cpp
section_t(std::string name, std::uint64_t addr, std::vector<std::uint8_t> bytes, section_flags_t flags);
```
Creates a section. Use `image_t::handle_add_section` or `handle_load_section`.

### `handle_name`
```cpp
std::string_view handle_name() const noexcept;
```
Returns the section name.
```cpp
std::printf("%s\n", std::string(s->handle_name()).c_str());
```

### `handle_addr`
```cpp
std::uint64_t handle_addr() const noexcept;
```
Returns the section's virtual address.
```cpp
const auto va = s->handle_addr();
```

### `handle_size`
```cpp
std::size_t handle_size() const noexcept;
```
Returns the section's size in bytes.
```cpp
const auto size = s->handle_size();
```

### `handle_bytes`
```cpp
std::span<const std::uint8_t> handle_bytes() const noexcept;
```
Returns the section's bytes.
```cpp
const auto bytes = s->handle_bytes();
```

### `handle_set_bytes`
```cpp
void handle_set_bytes(std::span<const std::uint8_t> bytes);
```
Replaces the section's bytes. The section's size changes to match.
```cpp
s->handle_set_bytes(new_bytes);
```

Rewriting works for a section from the input file too: the same-size bytes are written in place at save. A section from the input file cannot change size this way; use `image_t::handle_extend_section` to add bytes at its end.

### `handle_write_at`
```cpp
void handle_write_at(std::uint64_t offset, std::span<const std::uint8_t> bytes);
```
Overwrites part of the section's bytes at `offset`, without changing its size. Throws `error_t` if the bytes would run past the end of the section. `handle_extend_section` uses it.
```cpp
s->handle_write_at(0x10, std::vector<std::uint8_t>{0x90, 0x90});
```

### `handle_flags`
```cpp
section_flags_t handle_flags() const noexcept;
```
Returns the section's flags.
```cpp
const auto flags = s->handle_flags();
```

### `handle_set_flags`
```cpp
void handle_set_flags(section_flags_t flags) noexcept;
```
Replaces the section's flags.
```cpp
s->handle_set_flags(twilight::section_flags_t::read);
```

### `handle_contains`
```cpp
bool handle_contains(std::uint64_t addr) const noexcept;
```
Returns true if `addr` lies inside the section.
```cpp
if (s->handle_contains(entry)) { /* ... */ }
```

## Imports and exports

Declared in `model/import.hpp` and `model/export.hpp`.

### `import_t` constructor
```cpp
import_t(std::string module, std::string name, std::uint16_t ordinal, bool by_ordinal, std::uint64_t iat_slot);
```
Creates an import record. `iat_slot` is the address of the IAT slot for the import.
```cpp
twilight::import_t imp("KERNEL32.dll", "ExitProcess", 0, false, slot_va);
```

### `import_t` accessors
```cpp
std::string_view handle_module() const noexcept;
std::string_view handle_name() const noexcept;
std::uint16_t handle_ordinal() const noexcept;
bool handle_is_by_ordinal() const noexcept;
std::uint64_t handle_iat_slot() const noexcept;
```
Return the module, the name, the ordinal, whether the import is by ordinal, and the IAT slot address.
```cpp
std::printf("%s!%s at 0x%llx\n", std::string(imp->handle_module()).c_str(), std::string(imp->handle_name()).c_str(), static_cast<unsigned long long>(imp->handle_iat_slot()));
```

### `export_t` constructor
```cpp
export_t(std::string name, std::uint16_t ordinal, std::uint64_t addr);
```
Creates an export record.
```cpp
twilight::export_t ex("probe", 1, fn->handle_addr());
```

### `export_t` accessors
```cpp
std::string_view handle_name() const noexcept;
std::uint16_t handle_ordinal() const noexcept;
std::uint64_t handle_addr() const noexcept;
```
Return the name, the ordinal and the address.
```cpp
std::printf("%s at 0x%llx\n", std::string(ex->handle_name()).c_str(), static_cast<unsigned long long>(ex->handle_addr()));
```

## Terminators (`terminator_t`)

Declared in `model/terminator.hpp`. Every block has one terminator, which describes how control leaves the block.

### `terminator_type_t`
```cpp
enum class terminator_type_t : std::uint8_t { fallthrough, jump, conditional, ret, indirect, trap };
```
The kinds of block exit.

### `handle_type`
```cpp
terminator_type_t handle_type() const noexcept;
```
Returns the exit kind.
```cpp
if (bb->handle_terminator()->handle_type() == twilight::terminator_type_t::ret) { /* ... */ }
```

### `handle_is_conditional`
```cpp
bool handle_is_conditional() const noexcept;
```
Returns true for a conditional exit.
```cpp
if (term->handle_is_conditional()) { /* ... */ }
```

### `handle_is_return`
```cpp
bool handle_is_return() const noexcept;
```
Returns true for a return.
```cpp
if (term->handle_is_return()) { /* ... */ }
```

### `handle_is_indirect`
```cpp
bool handle_is_indirect() const noexcept;
```
Returns true for an indirect exit.
```cpp
if (term->handle_is_indirect()) { /* ... */ }
```

### `handle_condition`
```cpp
condition_t handle_condition() const noexcept;
```
Returns the condition of a conditional exit.
```cpp
const auto cond = term->handle_condition();
```

### `handle_taken`
```cpp
basic_block_t* handle_taken() const noexcept;
```
Returns the block a conditional exit takes when the condition holds.
```cpp
auto* taken = term->handle_taken();
```

### `handle_fallthrough`
```cpp
basic_block_t* handle_fallthrough() const noexcept;
```
Returns the block control falls into.
```cpp
auto* next = term->handle_fallthrough();
```

### `handle_target`
```cpp
basic_block_t* handle_target() const noexcept;
```
Returns the block of an unconditional jump.
```cpp
auto* dest = term->handle_target();
```

### `handle_assign`
```cpp
void handle_assign(terminator_type_t type, condition_t condition, basic_block_t* taken,
                   basic_block_t* fallthrough, basic_block_t* target) noexcept;
```
Sets all fields of the terminator at once. Changing a terminator this way does not commit the function.
```cpp
term->handle_assign(twilight::terminator_type_t::ret, twilight::condition_t::o, nullptr, nullptr, nullptr);
```

## Labels, items and targets

Declared in `layout/label.hpp`, `layout/item.hpp` and `layout/types.hpp`. Labels mark places in the code, and items are what the layout places.

### `label_t::handle_is_bound`
```cpp
bool handle_is_bound() const noexcept;
```
Returns true once the label has been bound.
```cpp
if (label->handle_is_bound()) { /* ... */ }
```

### `label_t::handle_marker`
```cpp
item_t* handle_marker() const noexcept;
```
Returns the item the label is attached to, or `nullptr`.
```cpp
auto* marker = label->handle_marker();
```

### `label_t::handle_attach`
```cpp
void handle_attach(item_t* marker);
```
Attaches the label to a marker item. Throws `layout_error_t` if the label is already bound. Use `emitter_t::handle_bind` instead.
```cpp
label->handle_attach(marker);
```

### `item_type_t`
```cpp
enum class item_type_t : std::uint8_t { label, bytes, original, branch, rip };
```
The kinds of layout item: a label marker, raw bytes, an original instruction, a branch, or a rip-relative instruction.

### `branch_kind_t`
```cpp
enum class branch_kind_t : std::uint8_t { jump, conditional, call };
```
The kinds of branch item.

### `item_fixup_t`
```cpp
struct item_fixup_t {
    std::size_t offset = 0;
    fixup_type_t kind = fixup_type_t::abs64;
    target_t target;
};
```
A value to fill in at `offset` in an item's bytes, once the target is placed.

### `item_t`
```cpp
struct item_t {
    item_type_t type;
    std::vector<std::uint8_t> bytes;
    std::vector<item_fixup_t> fixups;
    instruction_t* insn;
    label_t* label;
    branch_kind_t branch;
    condition_t condition;
    branch_size_t size_policy;
    target_t target;
    std::size_t disp_offset;
};
```
A layout item. Fields are set by the emitter, and the layout reads them.

### `target_kind_t`
```cpp
enum class target_kind_t : std::uint8_t { none, label, function, address };
```
The kinds of target a branch, fix-up or reference can have.

### `target_t`
```cpp
struct target_t {
    target_kind_t kind = target_kind_t::none;
    label_t* label = nullptr;
    function_t* function = nullptr;
    std::uint64_t address = 0;
};
```
A place to branch to or refer to: a label, a function, or an absolute address.
```cpp
twilight::target_t t{twilight::target_kind_t::address, nullptr, nullptr, 0x140001000};
```

### `branch_size_t`
```cpp
enum class branch_size_t : std::uint8_t { auto_, short_, near_ };
```
The encoding size of a branch: chosen by the layout (`auto_`), or forced to short or near.
```cpp
e->handle_jmp(label, twilight::branch_size_t::near_);
```
## Layout (`layout_t`)

Declared in `layout/layout.hpp`. The layout places functions at a base address, sizes instructions, resolves branches and produces the bytes and relocations. `image_t::handle_save` runs it for you. Call it directly to get addresses before saving.

### `layout_t` constructor
```cpp
layout_t(const std::vector<function_t*>& functions, std::uint64_t base);
```
Places the given functions starting at `base`, then resolves branches and encodes the bytes.
```cpp
twilight::layout_t lay({fn}, 0x140010000);
```

### `handle_base`
```cpp
std::uint64_t handle_base() const noexcept;
```
Returns the base address the layout was built for.
```cpp
const auto base = lay.handle_base();
```

### `handle_end`
```cpp
std::uint64_t handle_end() const noexcept;
```
Returns the address just past the last placed byte.
```cpp
const auto end = lay.handle_end();
```

### `handle_addr` (function)
```cpp
std::uint64_t handle_addr(const function_t* fn) const;
```
Returns the placed address of a function. Throws `layout_error_t` if the function is not part of this layout.
```cpp
const auto where = lay.handle_addr(fn);
```

### `handle_end` (function)
```cpp
std::uint64_t handle_end(const function_t* fn) const;
```
Returns the address just past a function's last byte.
```cpp
const auto stop = lay.handle_end(fn);
```

### `handle_addr` (block)
```cpp
std::uint64_t handle_addr(const basic_block_t* bb) const;
```
Returns the placed address of a block.
```cpp
const auto bb_addr = lay.handle_addr(bb);
```

### `handle_addr` (label)
```cpp
std::uint64_t handle_addr(const label_t* label) const;
```
Returns the placed address of a label. Throws layout_error_t if the label is not bound in this layout.
```cpp
const auto target = lay.handle_addr(label);
```

### `handle_size_of`
```cpp
std::size_t handle_size_of(const instruction_t* insn) const;
```
Returns the encoded size of an instruction after layout.
```cpp
const auto size = lay.handle_size_of(insn);
```

### `handle_branch_size`
```cpp
branch_size_t handle_branch_size(const instruction_t* insn) const;
```
Returns the form the layout chose for a branch instruction.
```cpp
if (lay.handle_branch_size(insn) == twilight::branch_size_t::short_) { /* ... */ }
```

### `handle_bytes`
```cpp
const std::vector<std::uint8_t>& handle_bytes() const noexcept;
```
Returns the encoded bytes for the whole layout.
```cpp
const auto& code = lay.handle_bytes();
```

### `handle_relocations`
```cpp
const std::vector<relocation_t>& handle_relocations() const noexcept;
```
Returns the places where a value depends on the load address. The writer records them in the relocation table.
```cpp
for (const auto& r : lay.handle_relocations()) { /* r.address, r.wide */ }
```

### `relocation_t`
```cpp
struct relocation_t {
    std::uint64_t address;
    bool wide;
};
```
A relocation site. `wide` is true for a 64-bit value.

## Emitter (`emitter_t`)

Declared in `core/emitter.hpp`. The emitter writes code into a function. It is passed to every emit callback. Developers do not construct one. The instance methods emit one instruction or item each, at the current position. Every method throws `error_t` if the instruction cannot be encoded with its operands.

### `emitter_t` constructor
```cpp
emitter_t(image_t* image, function_t* function, basic_block_t* block, std::size_t index);
```
Creates an emitter that writes into `block` at `index`. The library creates these for you.

### Operand helpers

These are static. They build operands for the instruction methods.

#### `handle_reg8`
```cpp
static operand_t handle_reg8(reg_t r);
```
Returns an 8-bit view of a register, such as `al`.
```cpp
e->handle_mov(twilight::emitter_t::handle_reg8(twilight::reg_t::rax), twilight::operand_t(std::int64_t(1)));
```

#### `handle_reg16`
```cpp
static operand_t handle_reg16(reg_t r);
```
Returns a 16-bit view of a register, such as `ax`.
```cpp
e->handle_mov(twilight::emitter_t::handle_reg16(twilight::reg_t::rax), twilight::operand_t(std::int64_t(1)));
```

#### `handle_reg32`
```cpp
static operand_t handle_reg32(reg_t r);
```
Returns a 32-bit view of a register, such as `eax`. Writing it zeroes the upper 32 bits.
```cpp
e->handle_mov(twilight::emitter_t::handle_reg32(twilight::reg_t::rax), twilight::operand_t(std::int64_t(1)));
```

#### `handle_mem`
```cpp
static operand_t handle_mem(reg_t base, std::int32_t disp);
```
Returns the memory operand `[base + disp]`. Give it a size with one of the `*_ptr` helpers.
```cpp
const auto slot = twilight::emitter_t::handle_qword_ptr(twilight::emitter_t::handle_mem(twilight::reg_t::rsp, 8));
```

#### `handle_index_ptr`
```cpp
static operand_t handle_index_ptr(reg_t base, reg_t index, std::uint8_t scale);
```
Returns the memory operand `[base + index * scale]`.
```cpp
const auto elem = twilight::emitter_t::handle_qword_ptr(
    twilight::emitter_t::handle_index_ptr(twilight::reg_t::r10, twilight::reg_t::r11, 8));
```

#### `handle_byte_ptr`
```cpp
static operand_t handle_byte_ptr(operand_t op);
```
Gives a memory operand an 8-bit size.
```cpp
twilight::emitter_t::handle_byte_ptr(twilight::emitter_t::handle_mem(twilight::reg_t::rax, 0));
```

#### `handle_word_ptr`
```cpp
static operand_t handle_word_ptr(operand_t op);
```
Gives a memory operand a 16-bit size.
```cpp
twilight::emitter_t::handle_word_ptr(twilight::emitter_t::handle_mem(twilight::reg_t::rax, 0));
```

#### `handle_dword_ptr`
```cpp
static operand_t handle_dword_ptr(operand_t op);
```
Gives a memory operand a 32-bit size.
```cpp
twilight::emitter_t::handle_dword_ptr(twilight::emitter_t::handle_mem(twilight::reg_t::rax, 0));
```

#### `handle_qword_ptr`
```cpp
static operand_t handle_qword_ptr(operand_t op);
```
Gives a memory operand a 64-bit size.
```cpp
twilight::emitter_t::handle_qword_ptr(twilight::emitter_t::handle_mem(twilight::reg_t::rax, 0));
```

#### `handle_gs_qword`
```cpp
static operand_t handle_gs_qword(std::uint32_t offset);
```
Returns the 64-bit memory operand `gs:[offset]`, used for Thread Environment Block fields.
```cpp
e->handle_mov(twilight::operand_t(twilight::reg_t::rax), twilight::emitter_t::handle_gs_qword(0x60));
```

#### `handle_rip`
```cpp
static operand_t handle_rip(label_t* target);
```
Returns a rip-relative memory operand that refers to `target`. The layout computes the displacement.
```cpp
e->handle_mov(twilight::operand_t(twilight::reg_t::rax), twilight::emitter_t::handle_rip(data_label));
```

#### `handle_section_addr`
```cpp
static operand_t handle_section_addr(const section_t* section);
```
Returns a 64-bit immediate holding the address of a section. The value is fixed up at save.
```cpp
e->handle_mov(twilight::operand_t(twilight::reg_t::rcx), twilight::emitter_t::handle_section_addr(bytecode));
```

### Labels

#### `handle_label`
```cpp
label_t* handle_label();
```
Creates a new label.
```cpp
auto* loop = e->handle_label();
```

#### `handle_bind`
```cpp
void handle_bind(label_t* label);
```
Binds a label at the current position. Throws `layout_error_t` for a null label, or for a label bound twice.
```cpp
e->handle_bind(loop);
```

#### `handle_is_bound`
```cpp
bool handle_is_bound(const label_t* label) const;
```
Returns true if the label has been bound.
```cpp
if (e->handle_is_bound(loop)) { /* ... */ }
```

### Data movement

#### `handle_mov`
```cpp
void handle_mov(operand_t dst, operand_t src);
```
Emits `mov dst, src`.
```cpp
e->handle_mov(twilight::operand_t(twilight::reg_t::rax), twilight::operand_t(twilight::reg_t::rcx));
```

#### `handle_lea`
```cpp
void handle_lea(operand_t dst, operand_t src);
```
Emits `lea dst, src`. `src` should be a memory operand. Flags are not changed.
```cpp
e->handle_lea(twilight::operand_t(twilight::reg_t::rax), twilight::emitter_t::handle_index_ptr(twilight::reg_t::rcx, twilight::reg_t::rdx, 1));
```

#### `handle_movzx`
```cpp
void handle_movzx(operand_t dst, operand_t src);
```
Emits `movzx dst, src`, zero-extending a byte or word into a wider register.
```cpp
e->handle_movzx(twilight::emitter_t::handle_reg32(twilight::reg_t::rax), twilight::emitter_t::handle_byte_ptr(twilight::emitter_t::handle_mem(twilight::reg_t::r9, 0)));
```

#### `handle_push`
```cpp
void handle_push(operand_t src);
```
Emits `push src`.
```cpp
e->handle_push(twilight::operand_t(twilight::reg_t::rbp));
```

#### `handle_pop`
```cpp
void handle_pop(operand_t dst);
```
Emits `pop dst`.
```cpp
e->handle_pop(twilight::operand_t(twilight::reg_t::rbp));
```

### Arithmetic and logic

#### `handle_add`
```cpp
void handle_add(operand_t dst, operand_t src);
```
Emits `add dst, src`.
```cpp
e->handle_add(twilight::operand_t(twilight::reg_t::rsp), twilight::operand_t(std::int64_t(32)));
```

#### `handle_sub`
```cpp
void handle_sub(operand_t dst, operand_t src);
```
Emits `sub dst, src`.
```cpp
e->handle_sub(twilight::operand_t(twilight::reg_t::rsp), twilight::operand_t(std::int64_t(32)));
```

#### `handle_imul`
```cpp
void handle_imul(operand_t dst, operand_t src);
```
Emits the two-operand `imul dst, src`.
```cpp
e->handle_imul(twilight::operand_t(twilight::reg_t::rax), twilight::operand_t(twilight::reg_t::rcx));
```

#### `handle_xor`
```cpp
void handle_xor(operand_t dst, operand_t src);
```
Emits `xor dst, src`.
```cpp
e->handle_xor(twilight::operand_t(twilight::reg_t::r9), twilight::operand_t(twilight::reg_t::r9));
```

#### `handle_and`
```cpp
void handle_and(operand_t dst, operand_t src);
```
Emits `and dst, src`.
```cpp
e->handle_and(twilight::operand_t(twilight::reg_t::rsp), twilight::operand_t(std::int64_t(-16)));
```

#### `handle_or`
```cpp
void handle_or(operand_t dst, operand_t src);
```
Emits `or dst, src`.
```cpp
e->handle_or(twilight::operand_t(twilight::reg_t::rax), twilight::operand_t(std::int64_t(1)));
```

#### `handle_inc`
```cpp
void handle_inc(operand_t dst);
```
Emits `inc dst`.
```cpp
e->handle_inc(twilight::operand_t(twilight::reg_t::r9));
```

#### `handle_dec`
```cpp
void handle_dec(operand_t dst);
```
Emits `dec dst`.
```cpp
e->handle_dec(twilight::operand_t(twilight::reg_t::r9));
```

#### `handle_neg`
```cpp
void handle_neg(operand_t dst);
```
Emits `neg dst`.
```cpp
e->handle_neg(twilight::operand_t(twilight::reg_t::rax));
```

#### `handle_shl`
```cpp
void handle_shl(operand_t dst, operand_t count);
```
Emits `shl dst, count`. `count` is an immediate or `cl`.
```cpp
e->handle_shl(twilight::operand_t(twilight::reg_t::rax), twilight::operand_t(std::int64_t(3)));
```

#### `handle_shr`
```cpp
void handle_shr(operand_t dst, operand_t count);
```
Emits `shr dst, count`.
```cpp
e->handle_shr(twilight::operand_t(twilight::reg_t::rdx), twilight::emitter_t::handle_reg8(twilight::reg_t::rcx));
```

#### `handle_sar`
```cpp
void handle_sar(operand_t dst, operand_t count);
```
Emits `sar dst, count`.
```cpp
e->handle_sar(twilight::operand_t(twilight::reg_t::rax), twilight::operand_t(std::int64_t(1)));
```

#### `handle_ror`
```cpp
void handle_ror(operand_t dst, operand_t count);
```
Emits `ror dst, count`.
```cpp
e->handle_ror(twilight::operand_t(twilight::reg_t::rax), twilight::operand_t(std::int64_t(8)));
```

#### `handle_add_scaled`
```cpp
void handle_add_scaled(operand_t dst, operand_t src, std::uint8_t scale);
```
Emits `lea dst, [dst + src * scale]`. Both operands must be registers.
```cpp
e->handle_add_scaled(twilight::operand_t(twilight::reg_t::rax), twilight::operand_t(twilight::reg_t::rcx), 4);
```

#### `handle_cmp`
```cpp
void handle_cmp(operand_t a, operand_t b);
```
Emits `cmp a, b`, setting the flags.
```cpp
e->handle_cmp(twilight::operand_t(twilight::reg_t::r9), twilight::operand_t(twilight::reg_t::r10));
```

#### `handle_test`
```cpp
void handle_test(operand_t a, operand_t b);
```
Emits `test a, b`, setting the flags.
```cpp
e->handle_test(twilight::emitter_t::handle_reg8(twilight::reg_t::rax), twilight::operand_t(std::int64_t(1)));
```

### Flags and special instructions

#### `handle_pushfq`
```cpp
void handle_pushfq();
```
Emits `pushfq`.
```cpp
e->handle_pushfq();
```

#### `handle_popfq`
```cpp
void handle_popfq();
```
Emits `popfq`.
```cpp
e->handle_popfq();
```

#### `handle_rdtsc`
```cpp
void handle_rdtsc();
```
Emits `rdtsc`.
```cpp
e->handle_rdtsc();
```

#### `handle_nop`
```cpp
void handle_nop();
```
Emits `nop`.
```cpp
e->handle_nop();
```

#### `handle_ud2`
```cpp
void handle_ud2();
```
Emits `ud2`, which raises an invalid-opcode fault.
```cpp
e->handle_ud2();
```

#### `handle_ret`
```cpp
void handle_ret();
```
Emits `ret`.
```cpp
e->handle_ret();
```

### Branches and calls

#### `handle_jmp`
```cpp
void handle_jmp(label_t* target, branch_size_t size = branch_size_t::auto_);
```
Emits an unconditional jump to a label. The layout picks the short or near form unless `size` forces one.
```cpp
e->handle_jmp(loop);
```

#### `handle_jcc`
```cpp
void handle_jcc(condition_t cond, label_t* target, branch_size_t size = branch_size_t::auto_);
```
Emits a conditional jump to a label.
```cpp
e->handle_jcc(twilight::condition_t::b, loop);
```

#### `handle_je`
```cpp
void handle_je(label_t* target);
```
Emits `je`, the same as `handle_jcc(condition_t::e, target)`.
```cpp
e->handle_je(done);
```

#### `handle_jne`
```cpp
void handle_jne(label_t* target);
```
Emits `jne`, the same as `handle_jcc(condition_t::ne, target)`.
```cpp
e->handle_jne(retry);
```

#### `handle_jz`
```cpp
void handle_jz(label_t* target);
```
Same as `handle_je`.
```cpp
e->handle_jz(done);
```

#### `handle_jnz`
```cpp
void handle_jnz(label_t* target);
```
Same as `handle_jne`.
```cpp
e->handle_jnz(retry);
```

#### `handle_call`
```cpp
void handle_call(label_t* target);
```
Emits a call to a label.
```cpp
e->handle_call(helper_label);
```

#### `handle_call_function`
```cpp
void handle_call_function(function_t* fn);
```
Emits a call to a function. The call is resolved at layout.
```cpp
e->handle_call_function(interp);
```

#### `handle_call_feature`
```cpp
void handle_call_feature(feature_t slot);
```
Emits a call to a feature's routine, creating the routine if needed.
```cpp
e->handle_call_feature(twilight::feature_t::terminate);
```

#### `handle_call_api`
```cpp
void handle_call_api(api_t api, std::span<const operand_t> args = {});
```
Calls a runtime API through its IAT slot. The arguments go to `rcx`, `rdx`, `r8` and `r9` in order, so at most four are allowed. An argument may not read a register an earlier argument has overwritten. The stack is aligned and `rbp` is preserved. The result is in `rax`. The input must import the API, or `api_slot_address` throws `error_t`.
```cpp
const twilight::operand_t args[] = {twilight::operand_t(std::int64_t(0))};
e->handle_call_api(twilight::api_t::exit_process, args);
```

#### `handle_call_address`
```cpp
void handle_call_address(reg_t target, std::span<const operand_t> args = {});
```
Calls the address held in `target`. The arguments go to `rcx`, `rdx`, `r8` and `r9` in order, with the same rules as `handle_call_api`: at most four, and no argument may read a register that an earlier one overwrote. `target` can be any register except `rsp`, `rbp` and the argument registers. The stack is aligned and `rbp` is preserved. The result is in `rax`. Throws `error_t` if the target or the arguments break these rules, before any code is emitted.
```cpp
const twilight::operand_t args[] = {twilight::operand_t(std::int64_t(40)), twilight::operand_t(std::int64_t(2))};
e->handle_call_address(twilight::reg_t::r10, args);
```
#### `handle_api_addr`
```cpp
operand_t handle_api_addr(api_t api) const;
```
Returns the IAT slot address of an API as a 64-bit immediate. Throws if the input does not import the API.
```cpp
const auto slot = e->handle_api_addr(twilight::api_t::virtual_protect);
```

### Raw code

#### `handle_emit_encoded`
```cpp
void handle_emit_encoded(instruction_t* insn);
```
Emits an existing instruction again, at the current position. The layout encodes it there. Throws for a null instruction.
```cpp
e->handle_emit_encoded(insn);
```

#### `handle_emit_raw`
```cpp
void handle_emit_raw(std::span<const std::uint8_t> bytes);
```
Emits raw bytes as they are. Each instruction in the bytes is decoded, and the call throws `decode_error_t` if the bytes do not decode or if any instruction is position-dependent, meaning a relative branch or a rip-relative operand.
```cpp
const std::uint8_t nop_bytes[] = {0x90, 0x90};
e->handle_emit_raw(nop_bytes);
```

## Runtime: API, features and TLS

### API calls

Declared in `runtime/api_types.hpp` and `runtime/api.hpp`.

#### `api_t`
```cpp
enum class api_t : std::uint32_t {
    exit_process,
    virtual_protect,
    nt_open_process,
    nt_query_information_process,
};
```
The runtime APIs the library can call. Each one maps to a module and a name through `api_info`.
```cpp
e->handle_call_api(twilight::api_t::virtual_protect, args);
```

#### `api_info_t`
```cpp
struct api_info_t {
    std::string_view module;
    std::string_view name;
};
```
The module and export name of an API.

#### `api_info`
```cpp
api_info_t api_info(api_t api);
```
Returns the module and name of an API.
```cpp
const auto info = twilight::api_info(twilight::api_t::exit_process);
```

#### `api_slot_address`
```cpp
std::uint64_t api_slot_address(const std::vector<import_t*>& imports, api_t api);
```
Returns the IAT slot address of an API from a list of imports. Throws `error_t` if the list has no matching import.
```cpp
const auto slot = twilight::api_slot_address(image->handle_imports(), twilight::api_t::exit_process);
```

### Features

Declared in `runtime/feature_types.hpp`, `runtime/feature.hpp` and `image.hpp`. A feature is a runtime routine with a default implementation, which can be overridden. Protected code calls it through its routine.

#### `feature_t`
```cpp
enum class feature_t : std::uint32_t {
    terminate = 0,
};
```
Feature slots. `terminate` is built in. Its default calls `ExitProcess` with 0.
```cpp
e->handle_call_feature(twilight::feature_t::terminate);
```

#### `feature_slot_t`
```cpp
struct feature_slot_t {
    std::string name;
    std::function<void(emitter_t*)> implementation;
    function_t* routine = nullptr;
};
```
The state of one feature: its name, its implementation, and its routine once one exists.

#### `image_t::handle_define_feature`
Documented under [Image](#image-image_t).
```cpp
auto slot = image->handle_define_feature("greet", [](twilight::emitter_t* e) { e->handle_ret(); });
```

#### `image_t::handle_add_feature`
Documented under [Image](#image-image_t).
```cpp
auto* routine = image->handle_add_feature("helper", [](twilight::emitter_t* e) { e->handle_ret(); });
```

#### `image_t::handle_override`
Documented under [Image](#image-image_t).
```cpp
image->handle_override(twilight::feature_t::terminate, [](twilight::emitter_t* e) { e->handle_ret(); });
```

#### `image_t::handle_feature_routine`
Documented under [Image](#image-image_t).
```cpp
auto* r = image->handle_feature_routine(twilight::feature_t::terminate);
```

### TLS

Declared in `runtime/tls.hpp`.

#### `tls_directory_t`
```cpp
struct tls_directory_t {
    std::uint64_t start_raw = 0;
    std::uint64_t end_raw = 0;
    std::uint64_t index = 0;
    std::uint32_t zero_fill = 0;
    std::uint32_t characteristics = 0;
    std::vector<std::uint64_t> callbacks;
};
```
The TLS directory of an input: its template bounds, index, zero-fill size, characteristics, and callback addresses.

#### `read_tls_directory`
```cpp
std::optional<tls_directory_t> read_tls_directory(const pe::file_t& f, std::span<const std::uint8_t> file);
```
Reads the TLS directory from the file. Returns an empty optional if the input has none. Throws `error_t` if the directory lies outside the file.
```cpp
const auto tls = twilight::read_tls_directory(image->handle_headers(), image->handle_file());
```

#### `tls_block_t`
```cpp
struct tls_block_t {
    std::vector<std::uint8_t> bytes;
    std::vector<std::size_t> pointer_offsets;
};
```
A built TLS block: its bytes, and the offsets of the pointers in it that need relocation.

#### `tls_directory_offset` and `tls_directory_size`
```cpp
inline constexpr std::size_t tls_directory_offset = 8;
inline constexpr std::size_t tls_directory_size = 40;
```
The offset of the directory inside the TLS block, and its size in bytes.

#### `tls_block_size`
```cpp
std::size_t tls_block_size(std::size_t callback_count);
```
Returns the size of a TLS block that holds `callback_count` callbacks.
```cpp
const auto size = twilight::tls_block_size(2);
```

#### `build_tls_block`
```cpp
tls_block_t build_tls_block(std::uint64_t section_va, const std::optional<tls_directory_t>& existing,
                            const std::vector<std::uint64_t>& callbacks);
```
Builds a TLS block at `section_va`, keeping the existing directory's fields and writing the given callbacks. The writer uses it when TLS callbacks are added.
```cpp
const auto block = twilight::build_tls_block(section_va, std::nullopt, {entry_va});
```

### Thread environment constants

Declared in `runtime/peb.hpp`, in namespace `twilight::peb`.

```cpp
inline constexpr std::uint32_t teb_self = 0x30;
inline constexpr std::uint32_t peb = 0x60;
inline constexpr std::uint32_t being_debugged = 0x02;
inline constexpr std::uint32_t ldr = 0x18;
```
Offsets of Windows Thread Environment Block and Process Environment Block fields: the TEB self pointer, the PEB pointer, the `BeingDebugged` flag, and the loader data pointer.
```cpp
e->handle_mov(twilight::operand_t(twilight::reg_t::rax), twilight::emitter_t::handle_gs_qword(twilight::peb::peb));
```

## Codec, operands and registers

Declared in `core/code/`.

### `reg_t`
```cpp
enum class reg_t : std::uint8_t {
    rax, rcx, rdx, rbx, rsp, rbp, rsi, rdi,
    r8, r9, r10, r11, r12, r13, r14, r15,
};
```
The 64-bit general-purpose registers. The index of a register is its value.
```cpp
const auto r = twilight::reg_t::r9;
```

### `condition_t`
```cpp
enum class condition_t : std::uint8_t {
    o, no, b, ae, e, ne, be, a, s, ns, p, np, l, ge, le, g,
};
```
The condition codes for conditional jumps and moves. Each condition's inverse is the value with its low bit flipped.
```cpp
e->handle_jcc(twilight::condition_t::ae, done);
```

### `mnemonic_t`
```cpp
enum class mnemonic_t : std::uint8_t {
    mov, movzx, lea, push, pop, add, sub, imul, xor_, and_, or_, inc, dec, cmp, test,
    pushfq, popfq, rdtsc, nop, ud2, ret, call, shl, shr, ror, neg, sar,
};
```
The mnemonics the emitter can write. `xor_`, `and_` and `or_` carry a trailing underscore.
```cpp
const auto m = twilight::mnemonic_t::lea;
```

### `operand_type_t`
```cpp
enum class operand_type_t : std::uint8_t { none, reg, imm, mem, other };
```
The kinds of operand.

### `segment_t`
```cpp
enum class segment_t : std::uint8_t { none, es, cs, ss, ds, fs, gs };
```
The segment override of a memory operand.

### `operand_t`
```cpp
struct operand_t {
    operand_type_t type = operand_type_t::none;
    reg_t reg = reg_t::rax;
    bool has_base = false;
    reg_t base = reg_t::rax;
    bool has_index = false;
    reg_t index = reg_t::rax;
    std::uint8_t scale = 1;
    bool has_displacement = false;
    bool rip_relative = false;
    segment_t segment = segment_t::none;
    std::int64_t value = 0;
    std::uint16_t size = 0;
    bool is_address = false;
    std::uintptr_t reference = 0;

    operand_t() = default;
    operand_t(reg_t r);
    operand_t(std::int64_t v);
};
```
An instruction operand. Build one from a register (`operand_t(reg_t)`), an immediate (`operand_t(std::int64_t)`), or with the emitter's helpers for memory.
```cpp
twilight::operand_t reg_op(twilight::reg_t::rax);
twilight::operand_t imm_op(std::int64_t(42));
```

### `operand_t` accessors
```cpp
bool handle_is_register() const noexcept;
bool handle_is_immediate() const noexcept;
bool handle_is_memory() const noexcept;
reg_t handle_reg() const noexcept;
std::int64_t handle_imm() const noexcept;
bool handle_has_base() const noexcept;
reg_t handle_base() const noexcept;
bool handle_has_index() const noexcept;
reg_t handle_index() const noexcept;
std::uint8_t handle_scale() const noexcept;
std::int64_t handle_disp() const noexcept;
bool handle_is_rip_relative() const noexcept;
segment_t handle_segment() const noexcept;
std::uint16_t handle_size() const noexcept;
```
Read the operand's kind (`handle_is_*`), its register (`handle_reg`, `handle_base`, `handle_index`), its immediate or displacement (`handle_imm`, `handle_disp`), its scale, segment and size.
```cpp
if (op->handle_is_memory() && op->handle_has_base()) { /* [base + disp] */ }
```

### `insn_info_t`
```cpp
struct insn_info_t {
    branch_type_t branch = branch_type_t::none;
    bool indirect = false;
    bool relative = false;
    bool has_condition = false;
    condition_t condition = condition_t::o;
    std::uint64_t target = 0;
    std::vector<operand_t> operands;
    reg_effects_t effects;
};
```
Decoded facts about an instruction: its branch kind, whether it is indirect or relative, its condition, its absolute target, its operands, and the registers it reads and writes.

### `branch_type_t`
```cpp
enum class branch_type_t : std::uint8_t { none, jump, conditional, call, ret, trap };
```
The branch kind of an instruction.

### `reg_effects_t`
```cpp
struct reg_effects_t {
    std::uint32_t use = 0;
    std::uint32_t def = 0;
};
```
Bit masks of the registers an instruction reads (`use`) and writes (`def`). Bit `n` is register `n` in `reg_t` order, and bit 16 is the flags.
```cpp
const bool reads_rax = (insn->handle_info().effects.use & 1u) != 0;
```

### `decoded_t`
```cpp
struct decoded_t {
    std::uint64_t address = 0;
    std::vector<std::uint8_t> bytes;
    std::string mnemonic;
    insn_info_t info;
};
```
A decoded instruction: its address, bytes, mnemonic and information.

### `code::decode`
```cpp
decoded_t decode(std::span<const std::uint8_t> bytes, std::uint64_t address);
```
Decodes one instruction at the start of `bytes`, which lies at `address`. Throws `decode_error_t` if the bytes are not a valid instruction.
```cpp
const auto d = twilight::code::decode(bytes, 0x140001000);
```

### `encoded_insn_t`
```cpp
struct encoded_insn_t {
    std::vector<std::uint8_t> bytes;
    std::vector<fixup_site_t> sites;
};
```
Encoded bytes and the fix-up sites in them.

### `code::encode_decoded`
```cpp
encoded_insn_t encode_decoded(const decoded_t& insn);
```
Encodes a decoded instruction, giving its bytes and any fix-up sites.
```cpp
const auto enc = twilight::code::encode_decoded(d);
```

### `fixup_type_t`
```cpp
enum class fixup_type_t : std::uint8_t { rel8, rel32, rip32, abs32, abs64, secrel };
```
The kinds of value that can be fixed up in code or data.

### `target_ref_t`
```cpp
struct target_ref_t {
    enum class type_t { label, section, function, api, symbol } type;
    std::uint64_t id;
};
```
A reference to a target of a fix-up, by kind and id.

### `fixup_site_t`
```cpp
struct fixup_site_t {
    std::size_t offset;
    fixup_type_t type;
    target_ref_t target;
};
```
A place in encoded bytes that needs a fix-up.

### Codec internals

Declared in `core/code/zydis_bridge.hpp`, in namespace `twilight::code::bridge`. These are internal and are used by the codec and the emitter.

#### `raw_decode_t`
```cpp
struct raw_decode_t {
    std::size_t length = 0;
    std::string mnemonic;
    insn_info_t info;
};
```
The raw result of decoding one instruction.

#### `decode_raw`
```cpp
bool decode_raw(std::span<const std::uint8_t> bytes, std::uint64_t address, raw_decode_t& out);
```
Decodes one instruction into `out`. Returns false if the bytes are not valid.

#### `reencode`
```cpp
std::vector<std::uint8_t> reencode(std::span<const std::uint8_t> bytes, std::uint64_t address);
```
Decodes and re-encodes an instruction, returning its new bytes.

#### `encode_general`
```cpp
std::vector<std::uint8_t> encode_general(mnemonic_t mnemonic, std::span<const operand_t> operands, std::uint16_t size_bits);
```
Encodes a mnemonic with operands. An empty result means the operands cannot be encoded, and the emitter throws on it.

#### `rip_displacement_offset`
```cpp
std::size_t rip_displacement_offset(std::span<const std::uint8_t> bytes);
```
Returns the offset of the rip-relative displacement in encoded bytes, or `no_displacement`.

#### `no_displacement`
```cpp
constexpr std::size_t no_displacement = static_cast<std::size_t>(-1);
```
The value `rip_displacement_offset` returns when there is no displacement.

## Analysis

Declared in `analysis/cfg.hpp` and `analysis/liveness.hpp`.

### `build_blocks`
```cpp
void build_blocks(const image_t& image, function_t& fn);
```
Decodes a function's bytes and builds its blocks, instructions, branches and unresolved-edge flags. It follows direct branches, and it follows MSVC-style switch tables whose entries stay inside the function: the case bodies join the function, and the dispatch itself stays unresolved. A table ends at the first target that conflicts with code already decoded, and a table with fewer than three accepted targets is ignored. The disassembler calls it for each function. Call it yourself for a function you loaded with `handle_load_function`.

It does not throw for bad code. If the function's bytes cannot be analysed, the function is marked skipped (`handle_is_skipped`), keeps no blocks, and the reason is in `handle_skip_reason`. A function that is already skipped is left as it is.
```cpp
auto* fn = image->handle_load_function(addr, size, "probe");
twilight::analysis::build_blocks(*image, *fn);
```

### `ensure_liveness`
```cpp
void ensure_liveness(const function_t& fn);
```
Computes liveness for a function if the cached result is out of date. The register and flag queries call it for you.
```cpp
twilight::analysis::ensure_liveness(*fn);
```
## Unwind data

Declared in `unwind/frame.hpp` and `unwind/unwind_build.hpp`. Replaced and new functions need unwind data so that exceptions can pass through them.

### `frame_t`
```cpp
struct frame_t {
    std::vector<reg_t> pushed;
    std::uint32_t stack_alloc = 0;
    std::optional<reg_t> frame_register;
    std::uint8_t frame_offset = 0;
};
```
Describes a function's prolog: the registers it pushes, the bytes it allocates on the stack, and an optional frame register with its offset.
```cpp
twilight::frame_t frame;
frame.pushed = {twilight::reg_t::rbp};
frame.stack_alloc = 128;
fn->handle_set_frame(frame);
```

### `encode_frame`
```cpp
std::vector<std::uint8_t> encode_frame(const frame_t& frame, std::span<const std::uint8_t> code, std::uint64_t addr, std::string_view name);
```
Encodes the UNWIND_INFO for a frame. `code` and `addr` give the function's bytes and address, and `name` is used in error messages. Throws `unwind_error_t` for a frame that cannot be encoded, such as a prolog longer than 255 bytes, a frame register of `rsp`, or a stack allocation that is not a multiple of 8.
```cpp
const auto info = twilight::encode_frame(frame, fn_bytes, fn_addr, "probe");
```

### `prolog_size_of`
```cpp
std::size_t prolog_size_of(std::span<const std::uint8_t> info);
```
Returns the prolog size recorded in encoded unwind info.
```cpp
const auto prolog = twilight::prolog_size_of(info);
```

### `has_handler_or_chain`
```cpp
bool has_handler_or_chain(std::span<const std::uint8_t> info);
```
Returns true if encoded unwind info has an exception handler or a chained entry.
```cpp
if (twilight::has_handler_or_chain(info)) { /* ... */ }
```

### `runtime_entry_t`
```cpp
struct runtime_entry_t {
    std::uint32_t begin;
    std::uint32_t end;
    std::uint32_t info;
};
```
One entry of the exception directory: the function's begin and end RVAs, and the RVA of its unwind info.

### `serialize_runtime_table`
```cpp
std::vector<std::uint8_t> serialize_runtime_table(std::vector<runtime_entry_t> entries);
```
Serializes runtime entries into the bytes of an exception directory table.
```cpp
const auto table = twilight::serialize_runtime_table({{0x1000, 0x1010, 0x2000}});
```

## PE format

Declared in `core/pe/`. The `pe` namespace is `twilight::pe`.

### Structures

Declared in `pe/structs.hpp`. Each structure mirrors one PE header or table, with the field names of the PE format.

- **`dos_header_t`**: `e_magic`, `e_lfanew`.
- **`file_header_t`**: `machine`, `number_of_sections`, `time_date_stamp`, `pointer_to_symbol_table`, `number_of_symbols`, `size_of_optional_header`, `characteristics`.
- **`optional_header_t`**: the PE32+ optional header fields, such as `image_base`, `section_alignment`, `file_alignment`, `size_of_image`, `size_of_headers`, `check_sum`, `dll_characteristics`, `number_of_rva_and_sizes`.
- **`data_directory_t`**: `virtual_address`, `size`.
- **`runtime_function_t`**: `begin_address`, `end_address`, `unwind_info_address`.
- **`section_header_t`**: `name` (8 bytes), `virtual_size`, `virtual_address`, `size_of_raw_data`, `pointer_to_raw_data`, `pointer_to_relocations`, `pointer_to_linenumbers`, `number_of_relocations`, `number_of_linenumbers`, `characteristics`.
- **`file_t`**: `dos`, `nt_offset`, `file`, `optional`, `directories` (16 entries), `sections`.

```cpp
const auto& headers = image->handle_headers();
std::printf("%zu sections\n", headers.sections.size());
```

Constants, also in `structs.hpp`: `dos_magic`, `nt_signature`, `machine_x64`, `magic_pe32_plus`, `dos_header_size`, `file_header_size`, `optional_header_fixed_size`, `data_directory_count`, `data_directory_size`, `section_header_size`.

### `pe::read_headers`
```cpp
file_t read_headers(std::span<const std::uint8_t> bytes);
```
Parses the headers of a PE32+ x64 file. Throws `parse_error_t` for a malformed file.
```cpp
const auto headers = twilight::pe::read_headers(file_bytes);
```

### `pe::write_image`
```cpp
std::vector<std::uint8_t> write_image(const file_t& f, std::span<const std::uint8_t> original);
```
Writes headers over a copy of the original file, returning the new bytes. The image's own save path uses a richer routine (see [Output](#output)).
```cpp
const auto out = twilight::pe::write_image(headers, file_bytes);
```

### `pe::write_headers_in_place`
```cpp
void write_headers_in_place(const file_t& f, std::span<std::uint8_t> image);
```
Writes the headers into a buffer that already holds the file.
```cpp
twilight::pe::write_headers_in_place(headers, out_bytes);
```

### `pe::find_directory`
```cpp
std::optional<data_directory_t> find_directory(const file_t& f, directory_type_t type);
```
Returns the data directory of the given type, or an empty optional if it is absent or empty.
```cpp
const auto imports = twilight::pe::find_directory(headers, twilight::pe::directory_type_t::imports);
```

### `pe::virtual_span`
```cpp
std::uint64_t virtual_span(const section_header_t& section) noexcept;
```
Returns the larger of a section's virtual size and its raw size.
```cpp
const auto span = twilight::pe::virtual_span(headers.sections[0]);
```

### `pe::section_for_rva`
```cpp
const section_header_t* section_for_rva(const file_t& f, std::uint32_t rva) noexcept;
```
Returns the section that contains an RVA, or `nullptr`.
```cpp
const auto* sec = twilight::pe::section_for_rva(headers, 0x1000);
```

### `pe::rva_to_offset`
```cpp
std::optional<std::size_t> rva_to_offset(const file_t& f, std::uint32_t rva);
```
Converts an RVA into a file offset, or returns an empty optional if the RVA is not in the file.
```cpp
const auto off = twilight::pe::rva_to_offset(headers, 0x1000);
```

### `import_entry_t`
```cpp
struct import_entry_t {
    std::string module;
    std::string name;
    std::uint16_t ordinal = 0;
    bool by_ordinal = false;
    std::uint32_t iat_rva = 0;
};
```
One import read from an input's import table.

### `export_entry_t`
```cpp
struct export_entry_t {
    std::string name;
    std::uint16_t ordinal = 0;
    std::uint32_t rva = 0;
};
```
One export read from an input's export table.

### `pe::read_runtime_functions`
```cpp
std::vector<runtime_function_t> read_runtime_functions(const file_t& f, std::span<const std::uint8_t> bytes);
```
Reads the exception directory: one entry per function with unwind data. An entry whose end is not after its begin is returned as it is, so the caller can skip that one function. The disassembler does this.
```cpp
const auto entries = twilight::pe::read_runtime_functions(headers, file_bytes);
```

### `pe::read_unwind_flags`
```cpp
std::uint8_t read_unwind_flags(const file_t& f, std::span<const std::uint8_t> bytes, const runtime_function_t& rf);
```
Returns the flags of a function's unwind info: `0x01` for an exception handler, `0x02` for a termination handler and `0x04` for a chained entry. Returns 0 if the unwind info is not in the file.
```cpp
const auto flags = twilight::pe::read_unwind_flags(headers, file_bytes, entries[0]);
```

### `pe::read_resources`
```cpp
std::vector<resource_t> read_resources(const file_t& f, std::span<const std::uint8_t> file);
```
Reads the resource directory of a file into a flat list of resources. Throws `error_t` for a malformed directory, a name or data entry outside the file, or a resource nested too deeply.
```cpp
const auto items = twilight::pe::read_resources(headers, file_bytes);
```

### `pe::write_resources`
```cpp
std::vector<std::uint8_t> write_resources(std::span<const resource_t> items, std::uint32_t base_rva);
```
Builds a resource directory for `items`, to be placed at `base_rva`, and returns its bytes. The data entries hold RVAs computed from `base_rva`. The entries are sorted as the loader expects. An empty list gives a 16-byte header. Throws `error_t` for a name longer than 65,535 characters.
```cpp
const auto blob = twilight::pe::write_resources(items, 0x9000);
```

### `pe::read_imports`
```cpp
std::vector<import_entry_t> read_imports(const file_t& f, std::span<const std::uint8_t> bytes);
```
Reads every import of the input.
```cpp
for (const auto& imp : twilight::pe::read_imports(headers, file_bytes)) { /* imp.module, imp.name */ }
```

### `pe::read_exports`
```cpp
std::vector<export_entry_t> read_exports(const file_t& f, std::span<const std::uint8_t> bytes);
```
Reads every export of the input.
```cpp
for (const auto& ex : twilight::pe::read_exports(headers, file_bytes)) { /* ex.name, ex.rva */ }
```

### `pe::validate_file`
```cpp
void validate_file(const file_t& f, std::size_t file_size);
```
Checks the headers against the file size. Throws `parse_error_t` if they disagree.
```cpp
twilight::pe::validate_file(headers, file_bytes.size());
```

### `pe::parse_error_t`
```cpp
class parse_error_t : public error_t {
public:
    parse_error_t(parse_error_type_t type, std::size_t offset, const std::string& message);
    parse_error_type_t type() const noexcept;
    std::size_t offset() const noexcept;
};
```
The error for a malformed PE file. `type()` says what is wrong, and `offset()` says where.
```cpp
try { twilight::pe::read_headers(bytes); }
catch (const twilight::pe::parse_error_t& e) { std::printf("offset %zu\n", e.offset()); }
```

### `directory_type_t`
```cpp
enum class directory_type_t : std::uint8_t {
    exports = 0, imports = 1, resources = 2, exception = 3, security = 4,
    relocations = 5, debug = 6, tls = 9, load_config = 10,
};
```
The index of each data directory.
```cpp
auto dir = twilight::pe::find_directory(headers, twilight::pe::directory_type_t::exception);
```

### `parse_error_type_t`
```cpp
enum class parse_error_type_t : std::uint8_t {
    not_a_pe, truncated, unsupported_machine, not_pe32_plus, bad_section, bad_directory,
};
```
The kinds of malformed file that `parse_error_t` reports.
```cpp
if (e.type() == twilight::pe::parse_error_type_t::truncated) { /* ... */ }
```

### `section_flags_t` and helpers
```cpp
enum class section_flags_t : std::uint32_t { read = 1, write = 2, execute = 4 };
constexpr section_flags_t operator|(section_flags_t a, section_flags_t b) noexcept;
constexpr section_flags_t operator&(section_flags_t a, section_flags_t b) noexcept;
constexpr bool has_flag(section_flags_t value, section_flags_t flag) noexcept;
```
The permissions of a section. The operators combine flags, and `has_flag` tests for one.
```cpp
const auto rw = twilight::section_flags_t::read | twilight::section_flags_t::write;
const bool can_write = twilight::has_flag(rw, twilight::section_flags_t::write);
```

### `pe::offsets`
```cpp
namespace twilight::pe::offsets {
inline constexpr std::size_t e_lfanew = 0x3C;
// file_header::*, optional_header::*, section_header::*
}
```
Byte offsets of the PE headers' fields within their structures, for example `optional_header::image_base` (24) and `section_header::virtual_address` (12). Use them when you edit raw header bytes.
```cpp
const auto base_at = twilight::pe::offsets::optional_header::image_base;
```

## Output

Declared in `core/output.hpp`.

### `build_output`
```cpp
std::vector<std::uint8_t> build_output(const image_t& image);
```
Builds the output file for an image. It lays out the code, writes the sections, the relocation table, the TLS and exception directories, and the header changes. It throws `guard_error_t` for Control Flow Guard images. `handle_to_bytes` and `handle_save` call it.
```cpp
const auto bytes = twilight::build_output(*image);
```

## Hashes

Declared in `hash/`, in namespace `twilight::hash`. A hash has a host version, which runs in C++, and an emitted version, which is machine code the library writes into a protected program. `verify_hash` checks that the two agree on test vectors.

### `hash_kind_t`
```cpp
enum class hash_kind_t : std::uint8_t { crc32, fnv1a, blake3, custom };
```
The kinds of hash.
```cpp
const auto kind = twilight::hash::hash_kind_t::fnv1a;
```

### `test_vector_t`
```cpp
struct test_vector_t {
    std::vector<std::uint8_t> input;
    std::vector<std::uint8_t> expected;
};
```
An input and the output a hash must produce for it.
```cpp
twilight::hash::test_vector_t v{{'a', 'b', 'c'}, {0x12, 0x34}};
```

### `hash_spec_t`
```cpp
struct hash_spec_t {
    hash_kind_t kind;
    std::size_t output_size;
};
```
The kind of hash and its output size in bytes.
```cpp
twilight::hash::hash_spec_t spec{twilight::hash::hash_kind_t::crc32, 4};
```

### `host_fn`
```cpp
using host_fn = std::function<std::vector<std::uint8_t>(std::span<const std::uint8_t>)>;
```
The host implementation of a hash: input bytes in, output bytes out.

### `emit_fn`
```cpp
using emit_fn = std::function<void(emitter_t*, reg_t data, reg_t length, reg_t out)>;
```
The emitted implementation of a hash. It writes machine code that reads the input from `data`, its length from `length`, and writes the output to `out`.

### `hash_impl_t`
```cpp
struct hash_impl_t {
    hash_spec_t spec;
    host_fn host;
    emit_fn emit;
    std::vector<test_vector_t> vectors;
};
```
A complete hash: its spec, its host and emitted implementations, and its test vectors.

### `spec_error_t`
```cpp
class spec_error_t : public error_t {
public:
    using error_t::error_t;
};
```
Thrown when a hash's output does not match its test vectors.

### `initialize_crc32`
```cpp
hash_impl_t initialize_crc32();
```
Returns the CRC-32 hash.
```cpp
const auto crc = twilight::hash::initialize_crc32();
```

### `initialize_fnv1a`
```cpp
hash_impl_t initialize_fnv1a();
```
Returns the FNV-1a hash.
```cpp
const auto fnv = twilight::hash::initialize_fnv1a();
```

### `initialize_blake3`
```cpp
hash_impl_t initialize_blake3();
```
Returns the BLAKE3 hash.
```cpp
const auto b3 = twilight::hash::initialize_blake3();
```

### `runner_fn`
```cpp
using runner_fn = std::function<std::vector<std::uint8_t>(std::span<const std::uint8_t>)>;
```
A function that runs a hash on input bytes and returns its output.

### `check_host`
```cpp
void check_host(const hash_impl_t& impl);
```
Runs the host implementation on every test vector. Throws `spec_error_t` on a mismatch.
```cpp
twilight::hash::check_host(twilight::hash::initialize_crc32());
```

### `check_emitted`
```cpp
void check_emitted(const hash_impl_t& impl, const runner_fn& run);
```
Runs the emitted implementation, through `run`, on every test vector. Throws `spec_error_t` on a mismatch.
```cpp
twilight::hash::check_emitted(impl, twilight::native_runner(impl));
```

### `native_runner`
```cpp
hash::runner_fn native_runner(const hash::hash_impl_t& impl);
```
Lays out the hash's emitted code, copies it into executable memory in this process, and returns a runner for it. The code runs in the calling process. Use it only on hash implementations you trust.
```cpp
const auto run = twilight::native_runner(twilight::hash::initialize_fnv1a());
const auto out = run(std::vector<std::uint8_t>{'a'});
```

### `verify_hash`
```cpp
void verify_hash(const hash_impl_t& impl);
```
Checks the host implementation, then the emitted one through `native_runner`. Throws `spec_error_t` on a mismatch.
```cpp
twilight::verify_hash(twilight::hash::initialize_blake3());
```

## Utilities

Declared in `utils/`, in namespace `twilight::utils`.

### `read_file`
```cpp
std::vector<std::uint8_t> read_file(const std::filesystem::path& path);
```
Reads a whole file. Throws `std::system_error` if it cannot be read.
```cpp
const auto bytes = twilight::utils::read_file("target.exe");
```

### `write_file`
```cpp
void write_file(const std::filesystem::path& path, std::span<const std::uint8_t> bytes);
```
Writes bytes to a file, replacing it. Throws `std::system_error` on failure.
```cpp
twilight::utils::write_file("out.bin", bytes);
```

### `to_hex`
```cpp
std::string to_hex(std::span<const std::uint8_t> bytes);
```
Returns the lowercase hexadecimal text of the bytes.
```cpp
std::printf("%s\n", twilight::utils::to_hex(bytes).c_str());
```

### `from_hex`
```cpp
std::vector<std::uint8_t> from_hex(std::string_view text);
```
Parses hexadecimal text into bytes. Throws `std::invalid_argument` on an odd length or a non-hex character.
```cpp
const auto bytes = twilight::utils::from_hex("48b8");
```

### `range_fits`
```cpp
constexpr bool range_fits(std::size_t offset, std::size_t length, std::size_t total) noexcept;
```
Returns true if `[offset, offset + length)` lies inside a buffer of `total` bytes.
```cpp
if (twilight::utils::range_fits(off, 8, file.size())) { /* safe to read */ }
```

### `is_power_of_two`
```cpp
constexpr bool is_power_of_two(std::uint64_t value) noexcept;
```
Returns true if `value` is a power of two.
```cpp
static_assert(twilight::utils::is_power_of_two(0x1000));
```

### `read_le16`, `read_le32`, `read_le64`
```cpp
inline std::uint16_t read_le16(std::span<const std::uint8_t> bytes, std::size_t offset) noexcept;
inline std::uint32_t read_le32(std::span<const std::uint8_t> bytes, std::size_t offset) noexcept;
inline std::uint64_t read_le64(std::span<const std::uint8_t> bytes, std::size_t offset) noexcept;
```
Read a little-endian 16, 32 or 64-bit value at `offset`. They do not check the bounds.
```cpp
const auto magic = twilight::utils::read_le16(file_bytes, 0);
```

### `write_le`
```cpp
inline void write_le(std::span<std::uint8_t> bytes, std::size_t offset, std::uint64_t value, std::size_t width) noexcept;
```
Writes the low `width` bytes of `value` in little-endian order at `offset`. It does not check the bounds.
```cpp
twilight::utils::write_le(out_bytes, 0x40, 0x4550, 4);
```

### `byte_pattern_t`
```cpp
struct byte_pattern_t {
    std::vector<std::uint8_t> bytes;
    std::vector<bool> care;

    static byte_pattern_t parse(std::string_view text);
    std::size_t size() const noexcept;
    bool matches_at(std::span<const std::uint8_t> data, std::size_t at) const noexcept;
};
```
A byte pattern: hex bytes separated by spaces, where `??` matches any byte. `parse` builds a pattern and throws `std::invalid_argument` if the text is not one. `size` returns the number of bytes. `matches_at` tests whether the pattern matches `data` at offset `at`.
```cpp
const auto p = twilight::utils::byte_pattern_t::parse("48 B8 ?? ?? 89");
const bool hit = p.matches_at(code, 0);
```

## Symbols

Declared in `symbols/pdb.hpp`, in namespace `twilight::symbols`. Symbol lookup uses DbgHelp, which is loaded at run time from `dbghelp.dll`.

### `symbol_t`
```cpp
struct symbol_t {
    std::uint64_t addr = 0;
    std::uint64_t size = 0;
    std::string name;
};
```
A function symbol: its address, its size and its name.

### `pdb_t` constructor
```cpp
pdb_t(const std::filesystem::path& image, const std::optional<std::filesystem::path>& pdb, std::uint64_t image_base);
```
Opens the symbols for a PE file. The PDB the image names is looked for next to the image, and in the folder of `pdb` if one is given. Check `loaded()` to see whether it worked.
```cpp
twilight::symbols::pdb_t pdb(std::filesystem::path("target.exe"), std::nullopt, image->handle_image_base());
```

### `pdb_t::loaded`
```cpp
bool loaded() const noexcept;
```
Returns true if a PDB is loaded.
```cpp
if (!pdb.loaded()) { /* no symbols */ }
```

### `pdb_t::find_at`
```cpp
std::optional<symbol_t> find_at(std::uint64_t addr) const;
```
Returns the function symbol that contains `addr`, or an empty optional if no PDB is loaded or none contains it.
```cpp
const auto sym = pdb.find_at(fn_addr);
```

## Records

These are plain structs the library passes around.

### `marker_site_t`
```cpp
struct marker_site_t {
    std::string name;
    function_t* fn = nullptr;
    std::uint64_t addr = 0;
    std::uint64_t size = 0;
};
```
One match of a registered marker: its name, its function, the address of its first instruction, and the size of the instructions it covers.
```cpp
for (const auto& site : image->handle_marker_sites()) { /* site.fn, site.addr, site.size */ }
```

### `data_fixup_t`
```cpp
struct data_fixup_t {
    std::uint64_t site;
    fixup_type_t kind;
    target_t target;
};
```
A recorded absolute fix-up on data: the address of the value, its kind, and its target.
```cpp
for (const auto& fx : image->handle_fixups()) { /* fx.site, fx.target */ }
```

### `relocation_t`
Documented under [Layout](#layout-layout_t).

### `liveness_cache_t`
```cpp
struct liveness_cache_t {
    bool valid = false;
    std::uint64_t generation = 0;
    std::map<const item_t*, std::uint32_t> before;
    std::map<const item_t*, std::uint32_t> after;
};
```
The liveness results of a function, cached until its generation changes. It is internal.

### `feature_slot_t`
Documented under [Runtime](#runtime-api-features-and-tls).

## Errors

Declared in `core/errors.hpp`, in namespace `twilight`. Every error derives from `error_t`, which derives from `std::runtime_error`.

### `error_t`
```cpp
class error_t : public std::runtime_error;
```
The base class of every library error. Catch it to handle any library error.
```cpp
try { twilight::disassemble(path); }
catch (const twilight::error_t& e) { std::printf("%s\n", e.what()); }
```

### `io_error_t`
```cpp
class io_error_t : public error_t;
```
Thrown when saving fails.
```cpp
catch (const twilight::io_error_t& e) { /* the target is unchanged */ }
```

### `layout_error_t`
```cpp
class layout_error_t : public error_t;
```
Thrown when code cannot be laid out, for example a label bound twice, a short branch that cannot reach its target, or a branch target out of range.
```cpp
catch (const twilight::layout_error_t& e) { /* ... */ }
```

### `stale_handle_error_t`
```cpp
class stale_handle_error_t : public error_t;
```
Thrown when a block or instruction handle is used after its function changed.
```cpp
catch (const twilight::stale_handle_error_t&) { /* query the function again */ }
```

### `decode_error_t`
```cpp
class decode_error_t : public error_t;
```
Thrown when bytes do not decode as x64, or when raw bytes contain a position-dependent instruction.
```cpp
catch (const twilight::decode_error_t&) { /* ... */ }
```

### `guard_error_t`
```cpp
class guard_error_t : public error_t;
```
Thrown when saving or building an image with Control Flow Guard tables.
```cpp
catch (const twilight::guard_error_t&) { /* not supported */ }
```

### `unwind_error_t`
```cpp
class unwind_error_t : public error_t;
```
Thrown when a frame cannot be encoded as unwind data.
```cpp
catch (const twilight::unwind_error_t&) { /* ... */ }
```

### `pe::parse_error_t`
Documented under [PE format](#pe-format).

### `hash::spec_error_t`
Documented under [Hashes](#hashes).