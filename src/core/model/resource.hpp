#pragma once

#include <concepts>
#include <cstddef>
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

#include "core/errors.hpp"

namespace twilight {

enum class resource_type_t : std::uint16_t {
    cursor = 1,
    bitmap = 2,
    icon = 3,
    menu = 4,
    dialog = 5,
    string = 6,
    font_directory = 7,
    font = 8,
    accelerator = 9,
    raw_data = 10,
    message_table = 11,
    group_cursor = 12,
    group_icon = 14,
    version = 16,
    dialog_include = 17,
    plug_and_play = 19,
    vxd = 20,
    animated_cursor = 21,
    animated_icon = 22,
    html = 23,
    manifest = 24,
};

std::wstring to_upper_case(std::wstring text);

class resource_id_t {
public:
    template <std::integral T>
        requires(!std::same_as<T, bool>)
    resource_id_t(T value) noexcept : id_(static_cast<std::uint16_t>(value)) {}

    resource_id_t(resource_type_t value) noexcept : id_(static_cast<std::uint16_t>(value)) {}

    resource_id_t(const wchar_t* text) : resource_id_t(std::wstring(text)) {}

    resource_id_t(std::wstring text) : name_(to_upper_case(std::move(text))) {
        if (name_.empty())
            throw error_t("resource names cannot be empty");
    }

    bool is_named() const noexcept { return !name_.empty(); }
    std::uint16_t id() const noexcept { return id_; }
    const std::wstring& name() const noexcept { return name_; }

private:
    std::uint16_t id_ = 0;
    std::wstring name_;
};

inline int compare_resource_names(const std::wstring& a, const std::wstring& b) noexcept {
    const int order = a.compare(b);
    return order < 0 ? -1 : (order > 0 ? 1 : 0);
}

inline int compare_resource_ids(const resource_id_t& a, const resource_id_t& b) noexcept {
    if (a.is_named() != b.is_named())
        return a.is_named() ? -1 : 1;
    if (a.is_named())
        return compare_resource_names(a.name(), b.name());
    if (a.id() != b.id())
        return a.id() < b.id() ? -1 : 1;
    return 0;
}

struct resource_t {
    resource_id_t type;
    resource_id_t name;
    std::uint16_t language = 0;
    std::uint32_t code_page = 0;
    std::vector<std::uint8_t> data;
};

}
