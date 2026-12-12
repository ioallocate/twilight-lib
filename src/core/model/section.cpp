#include "core/model/section.hpp"

#include <algorithm>
#include <cstddef>

#include "core/errors.hpp"

namespace twilight {

section_t::section_t(std::string name, std::uint64_t addr, std::vector<std::uint8_t> bytes, section_flags_t flags)
    : name_(std::move(name)), addr_(addr), bytes_(std::move(bytes)), flags_(flags) {}

std::string_view section_t::handle_name() const noexcept {
    return name_;
}

std::uint64_t section_t::handle_addr() const noexcept {
    return addr_;
}

std::size_t section_t::handle_size() const noexcept {
    return bytes_.size();
}

std::span<const std::uint8_t> section_t::handle_bytes() const noexcept {
    return bytes_;
}

void section_t::handle_set_bytes(std::span<const std::uint8_t> bytes) {
    if (bytes.size() != bytes_.size())
        throw error_t("section '" + name_ + "' cannot change size");
    std::copy(bytes.begin(), bytes.end(), bytes_.begin());
}

void section_t::handle_write_at(std::uint64_t offset, std::span<const std::uint8_t> bytes) {
    if (offset > bytes_.size() || bytes.size() > bytes_.size() - offset)
        throw error_t("write lies outside section '" + name_ + "'");
    std::copy(bytes.begin(), bytes.end(), bytes_.begin() + static_cast<std::ptrdiff_t>(offset));
}

section_flags_t section_t::handle_flags() const noexcept {
    return flags_;
}

void section_t::handle_set_flags(section_flags_t flags) noexcept {
    flags_ = flags;
}

bool section_t::handle_contains(std::uint64_t addr) const noexcept {
    return addr >= addr_ && addr - addr_ < bytes_.size();
}

}
