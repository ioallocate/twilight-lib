#pragma once

#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <vector>

#include "core/image.hpp"

namespace twilight {

struct marker_pattern_t {
    std::string name;
    std::string pattern;
};

struct load_options_t {
    std::vector<marker_pattern_t> markers;
    std::optional<std::filesystem::path> pdb;
};

std::unique_ptr<image_t> disassemble(const std::filesystem::path& path);

std::unique_ptr<image_t> disassemble(const std::filesystem::path& path, const load_options_t& options);

std::unique_ptr<image_t> disassemble(std::span<const std::uint8_t> bytes);

}
