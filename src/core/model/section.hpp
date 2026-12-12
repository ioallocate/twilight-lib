#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "core/pe/enums.hpp"

namespace twilight {

class section_t {
public:
    section_t(std::string name, std::uint64_t addr, std::vector<std::uint8_t> bytes, section_flags_t flags);

    std::string_view handle_name() const noexcept;
    std::uint64_t handle_addr() const noexcept;
    std::size_t handle_size() const noexcept;
    std::span<const std::uint8_t> handle_bytes() const noexcept;
    void handle_set_bytes(std::span<const std::uint8_t> bytes);
    void handle_write_at(std::uint64_t offset, std::span<const std::uint8_t> bytes);
    section_flags_t handle_flags() const noexcept;
    void handle_set_flags(section_flags_t flags) noexcept;
    bool handle_contains(std::uint64_t addr) const noexcept;

private:
    std::string name_;
    std::uint64_t addr_;
    std::vector<std::uint8_t> bytes_;
    section_flags_t flags_;
};

}
