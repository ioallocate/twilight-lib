#include "core/symbols/pdb.hpp"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <dbghelp.h>

#include <atomic>
#include <cstddef>
#include <string>
#include <vector>

namespace twilight::symbols {

namespace {

using init_fn = BOOL(WINAPI*)(HANDLE, PCWSTR, BOOL);
using load_fn = DWORD64(WINAPI*)(HANDLE, HANDLE, PCWSTR, PCWSTR, DWORD64, DWORD, PVOID, DWORD);
using info_fn = BOOL(WINAPI*)(HANDLE, DWORD64, PIMAGEHLP_MODULEW64);
using from_addr_fn = BOOL(WINAPI*)(HANDLE, DWORD64, PDWORD64, PSYMBOL_INFOW);
using cleanup_fn = BOOL(WINAPI*)(HANDLE);

struct dbghelp_t {
    init_fn init = nullptr;
    load_fn load = nullptr;
    info_fn info = nullptr;
    from_addr_fn from_addr = nullptr;
    cleanup_fn cleanup = nullptr;
};

const dbghelp_t* dbghelp() {
    static const dbghelp_t api = [] {
        dbghelp_t out;
        HMODULE lib = LoadLibraryW(L"dbghelp.dll");
        if (lib == nullptr)
            return out;
        out.init = reinterpret_cast<init_fn>(GetProcAddress(lib, "SymInitializeW"));
        out.load = reinterpret_cast<load_fn>(GetProcAddress(lib, "SymLoadModuleExW"));
        out.info = reinterpret_cast<info_fn>(GetProcAddress(lib, "SymGetModuleInfoW64"));
        out.from_addr = reinterpret_cast<from_addr_fn>(GetProcAddress(lib, "SymFromAddrW"));
        out.cleanup = reinterpret_cast<cleanup_fn>(GetProcAddress(lib, "SymCleanup"));
        if (!out.init || !out.load || !out.info || !out.from_addr || !out.cleanup)
            return dbghelp_t{};
        return out;
    }();
    return api.init != nullptr ? &api : nullptr;
}

std::atomic<std::uintptr_t> next_session{0x1000};

}

struct pdb_t::impl_t {
    const dbghelp_t* api = nullptr;
    HANDLE process = nullptr;
    DWORD64 base = 0;
    bool loaded = false;
};

pdb_t::pdb_t(const std::filesystem::path& image, const std::optional<std::filesystem::path>& pdb,
             std::uint64_t image_base)
    : impl_(std::make_unique<impl_t>()) {
    impl_->api = dbghelp();
    if (impl_->api == nullptr)
        return;
    impl_->process = reinterpret_cast<HANDLE>(next_session.fetch_add(16));

    std::wstring search = image.parent_path().wstring();
    if (pdb)
        search = pdb->parent_path().wstring() + L";" + search;
    if (!impl_->api->init(impl_->process, search.c_str(), FALSE))
        return;

    impl_->base = impl_->api->load(impl_->process, nullptr, image.c_str(), nullptr, image_base, 0, nullptr, 0);
    if (impl_->base == 0)
        return;

    IMAGEHLP_MODULEW64 info{};
    info.SizeOfStruct = sizeof(info);
    impl_->loaded = impl_->api->info(impl_->process, impl_->base, &info) != FALSE && info.SymType == SymPdb;
}

pdb_t::~pdb_t() {
    if (impl_ && impl_->api && impl_->process != nullptr)
        impl_->api->cleanup(impl_->process);
}

bool pdb_t::loaded() const noexcept {
    return impl_->loaded;
}

std::optional<symbol_t> pdb_t::find_at(std::uint64_t addr) const {
    if (!impl_->loaded)
        return std::nullopt;

    std::vector<std::byte> buffer(sizeof(SYMBOL_INFOW) + (MAX_SYM_NAME + 1) * sizeof(wchar_t));
    auto* sym = reinterpret_cast<SYMBOL_INFOW*>(buffer.data());
    sym->SizeOfStruct = sizeof(SYMBOL_INFOW);
    sym->MaxNameLen = MAX_SYM_NAME;
    DWORD64 displacement = 0;
    if (!impl_->api->from_addr(impl_->process, static_cast<DWORD64>(addr), &displacement, sym))
        return std::nullopt;

    symbol_t out;
    out.addr = static_cast<std::uint64_t>(sym->Address);
    out.size = sym->Size;
    for (ULONG i = 0; i < sym->NameLen; ++i)
        out.name.push_back(sym->Name[i] < 0x80 ? static_cast<char>(sym->Name[i]) : '?');
    return out;
}

}
