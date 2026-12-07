#include "core/runtime/api.hpp"

#include <array>
#include <cctype>
#include <cstddef>
#include <string>

#include "core/errors.hpp"

namespace twilight {

namespace {

constexpr std::array<api_info_t, 4> table = {{
    {"KERNEL32.dll", "ExitProcess"},
    {"KERNEL32.dll", "VirtualProtect"},
    {"ntdll.dll", "NtOpenProcess"},
    {"ntdll.dll", "NtQueryInformationProcess"},
}};

bool same_module(std::string_view a, std::string_view b) {
    if (a.size() != b.size())
        return false;
    for (std::size_t i = 0; i < a.size(); ++i)
        if (std::tolower(static_cast<unsigned char>(a[i])) != std::tolower(static_cast<unsigned char>(b[i])))
            return false;
    return true;
}

}

api_info_t api_info(api_t api) {
    return table.at(static_cast<std::size_t>(api));
}

std::uint64_t api_slot_address(const std::vector<import_t*>& imports, api_t api) {
    const api_info_t info = api_info(api);
    for (const import_t* imp : imports)
        if (!imp->handle_is_by_ordinal() && same_module(imp->handle_module(), info.module) &&
            imp->handle_name() == info.name)
            return imp->handle_iat_slot();
    throw error_t("the input does not import " + std::string(info.name) + " from " + std::string(info.module));
}

}
