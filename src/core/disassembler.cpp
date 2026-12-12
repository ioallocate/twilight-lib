#include "core/disassembler.hpp"

#include <algorithm>
#include <cstddef>
#include <map>
#include <memory>
#include <set>
#include <span>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#include "core/analysis/cfg.hpp"
#include "core/errors.hpp"
#include "core/pe/directories.hpp"
#include "core/pe/reader.hpp"
#include "core/pe/tables.hpp"
#include "core/pe/validate.hpp"
#include "core/symbols/pdb.hpp"
#include "utils/file.hpp"
#include "utils/pattern.hpp"

namespace twilight {

namespace {

constexpr std::uint32_t image_scn_mem_read = 0x40000000;
constexpr std::uint32_t image_scn_mem_write = 0x80000000;
constexpr std::uint32_t image_scn_mem_execute = 0x20000000;
constexpr std::uint8_t unwind_chain_info = 0x04;

section_flags_t map_section_flags(std::uint32_t characteristics) {
    section_flags_t flags{};
    if ((characteristics & image_scn_mem_read) != 0)
        flags = flags | section_flags_t::read;
    if ((characteristics & image_scn_mem_write) != 0)
        flags = flags | section_flags_t::write;
    if ((characteristics & image_scn_mem_execute) != 0)
        flags = flags | section_flags_t::execute;
    return flags;
}

std::string section_name(const pe::section_header_t& sh) {
    std::string name;
    for (char c : sh.name) {
        if (c == 0)
            break;
        name.push_back(c);
    }
    return name;
}

std::string hex8(std::uint32_t value) {
    static constexpr char digits[] = "0123456789ABCDEF";
    std::string out;
    for (int shift = 28; shift >= 0; shift -= 4)
        out.push_back(digits[(value >> shift) & 0xF]);
    return out;
}

void add_external_targets(const function_t& fn, std::set<std::uint64_t>& targets) {
    const std::uint64_t begin = fn.handle_addr();
    const std::uint64_t end = begin + fn.handle_size();
    for (const instruction_t* insn : fn.handle_instructions()) {
        const insn_info_t& info = insn->handle_info();
        const bool branch = info.branch == branch_type_t::jump || info.branch == branch_type_t::conditional ||
                            info.branch == branch_type_t::call;
        if (!branch || !info.relative)
            continue;
        if (info.target < begin || info.target >= end)
            targets.insert(info.target);
    }
}

std::unique_ptr<image_t> build_image(std::vector<std::uint8_t> file) {
    const pe::file_t headers = pe::read_headers(file);
    pe::validate_file(headers, file.size());
    auto image = std::make_unique<image_t>(headers, file);

    for (const pe::section_header_t& sh : headers.sections) {
        const std::uint64_t mapped = std::max<std::uint64_t>(sh.virtual_size, sh.size_of_raw_data);
        std::vector<std::uint8_t> bytes(static_cast<std::size_t>(mapped), 0);
        const std::size_t raw_size = std::min<std::size_t>(sh.size_of_raw_data, bytes.size());
        if (raw_size != 0)
            std::copy_n(file.begin() + static_cast<std::ptrdiff_t>(sh.pointer_to_raw_data), raw_size, bytes.begin());
        image->handle_load_section(section_name(sh), headers.optional.image_base + sh.virtual_address,
                                   std::move(bytes), map_section_flags(sh.characteristics));
    }

    const std::vector<pe::export_entry_t> exports = pe::read_exports(headers, file);
    std::map<std::uint32_t, std::string> names;
    for (const pe::export_entry_t& e : exports) {
        image->handle_add_export(export_t(e.name, e.ordinal, headers.optional.image_base + e.rva));
        names.emplace(e.rva, e.name);
    }

    for (const pe::import_entry_t& i : pe::read_imports(headers, file))
        image->handle_add_import(import_t(i.module, i.name, i.ordinal, i.by_ordinal,
                                          headers.optional.image_base + i.iat_rva));

    std::vector<pe::runtime_function_t> runtime = pe::read_runtime_functions(headers, file);
    std::sort(runtime.begin(), runtime.end(),
              [](const pe::runtime_function_t& a, const pe::runtime_function_t& b) {
                  return a.begin_address < b.begin_address;
              });
    auto load = [&](const pe::runtime_function_t& rf) {
        const auto named = names.find(rf.begin_address);
        std::string name = named != names.end() ? named->second : "sub_" + hex8(rf.begin_address);
        // An entry whose end is not after its begin has no extent. Its function is loaded with size zero and skipped.
        const bool bounded = rf.end_address > rf.begin_address;
        function_t* fn = image->handle_load_function(
            headers.optional.image_base + rf.begin_address,
            bounded ? static_cast<std::uint64_t>(rf.end_address) - rf.begin_address : 0, std::move(name));
        if (!bounded)
            fn->handle_mark_skipped("runtime function begins at or after its end");
        if (pe::read_unwind_flags(headers, file, rf) != 0)
            fn->handle_mark_exception_handler();
        return fn;
    };

    // A chained entry describes a piece of another function, and its bytes are not
    // always code: MSVC can place a jump table inside one. Such an entry is only
    // disassembled once a branch from code already walked reaches its start.
    std::vector<pe::runtime_function_t> fragments;
    std::set<std::uint64_t> reached;
    for (const pe::runtime_function_t& rf : runtime) {
        if ((pe::read_unwind_flags(headers, file, rf) & unwind_chain_info) != 0) {
            fragments.push_back(rf);
            continue;
        }
        function_t* fn = load(rf);
        analysis::build_blocks(*image, *fn);
        add_external_targets(*fn, reached);
    }

    bool grew = true;
    while (grew) {
        grew = false;
        for (auto it = fragments.begin(); it != fragments.end();) {
            if (reached.count(headers.optional.image_base + it->begin_address) == 0) {
                ++it;
                continue;
            }
            function_t* fn = load(*it);
            analysis::build_blocks(*image, *fn);
            add_external_targets(*fn, reached);
            it = fragments.erase(it);
            grew = true;
        }
    }

    return image;
}

}

std::unique_ptr<image_t> disassemble(const std::filesystem::path& path) {
    return build_image(utils::read_file(path));
}

namespace {

void place_markers(image_t& image, const std::filesystem::path& path, const load_options_t& options) {
    struct compiled_t {
        std::string name;
        utils::byte_pattern_t pattern;
    };
    std::vector<compiled_t> compiled;
    for (const marker_pattern_t& m : options.markers) {
        if (m.name.empty())
            throw error_t("a marker has no name");
        try {
            compiled.push_back(compiled_t{m.name, utils::byte_pattern_t::parse(m.pattern)});
        } catch (const std::invalid_argument& e) {
            throw error_t("marker " + m.name + ": " + e.what());
        }
    }

    std::unique_ptr<symbols::pdb_t> pdb;
    std::set<std::string> placed;
    std::set<std::string> outside_without_pdb;
    std::set<std::string> inside_skipped;

    for (section_t* section : image.handle_sections()) {
        if ((static_cast<std::uint32_t>(section->handle_flags()) & static_cast<std::uint32_t>(section_flags_t::execute)) == 0)
            continue;
        const auto bytes = section->handle_bytes();
        for (const compiled_t& c : compiled) {
            for (std::size_t i = 0; i < bytes.size(); ++i) {
                if (!c.pattern.matches_at(bytes, i))
                    continue;
                const std::uint64_t va = section->handle_addr() + i;

                function_t* fn = nullptr;
                for (function_t* listed : image.handle_functions())
                    if (listed->handle_addr() <= va && va < listed->handle_addr() + listed->handle_size())
                        fn = listed;
                if (fn == nullptr) {
                    if (!pdb)
                        pdb = std::make_unique<symbols::pdb_t>(path, options.pdb, image.handle_image_base());
                    if (!pdb->loaded()) {
                        outside_without_pdb.insert(c.name);
                        continue;
                    }
                    const auto sym = pdb->find_at(va);
                    if (!sym || sym->size == 0 || va < sym->addr || va >= sym->addr + sym->size)
                        continue;
                    fn = image.handle_load_function(sym->addr, sym->size, sym->name);
                    analysis::build_blocks(image, *fn);
                }
                if (fn->handle_is_skipped()) {
                    // The match is inside a function that was skipped. The marker is not placed, and that is not an error.
                    inside_skipped.insert(c.name);
                    continue;
                }

                const auto insns = fn->handle_instructions();
                std::size_t first = insns.size();
                for (std::size_t k = 0; k < insns.size(); ++k)
                    if (insns[k]->handle_addr() == va)
                        first = k;
                if (first == insns.size())
                    continue;

                const std::uint64_t end = va + c.pattern.size();
                std::uint64_t covered = va;
                for (std::size_t k = first; k < insns.size() && covered < end; ++k)
                    covered = insns[k]->handle_addr() + insns[k]->handle_length();
                if (covered < end)
                    continue;

                image.handle_add_marker_site(marker_site_t{c.name, fn, va, covered - va});
                placed.insert(c.name);
            }
        }
    }

    for (const compiled_t& c : compiled) {
        if (placed.find(c.name) != placed.end() || inside_skipped.find(c.name) != inside_skipped.end())
            continue;
        if (outside_without_pdb.find(c.name) != outside_without_pdb.end())
            throw error_t("marker " + c.name + " matches code with no unwind data, and no PDB gives its bounds");
        throw error_t("marker " + c.name + " is registered, but no function in the image matches it");
    }
}

}
std::unique_ptr<image_t> disassemble(const std::filesystem::path& path, const load_options_t& options) {
    std::unique_ptr<image_t> image = build_image(utils::read_file(path));
    if (!options.markers.empty())
        place_markers(*image, path, options);
    return image;
}

std::unique_ptr<image_t> disassemble(std::span<const std::uint8_t> bytes) {
    return build_image(std::vector<std::uint8_t>(bytes.begin(), bytes.end()));
}

}
