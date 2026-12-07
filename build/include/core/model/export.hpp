#pragma once

#include <cstdint>
#include <string>
#include <string_view>

namespace twilight {

class export_t {
public:
    export_t(std::string name, std::uint16_t ordinal, std::uint64_t addr)
        : name_(std::move(name)), ordinal_(ordinal), addr_(addr) {}

    std::string_view handle_name() const noexcept { return name_; }
    std::uint16_t handle_ordinal() const noexcept { return ordinal_; }
    std::uint64_t handle_addr() const noexcept { return addr_; }

private:
    std::string name_;
    std::uint16_t ordinal_;
    std::uint64_t addr_;
};

}
