#pragma once

#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>

namespace twilight::symbols {

struct symbol_t {
    std::uint64_t addr = 0;
    std::uint64_t size = 0;
    std::string name;
};

class pdb_t {
public:
    pdb_t(const std::filesystem::path& image, const std::optional<std::filesystem::path>& pdb,
          std::uint64_t image_base);
    ~pdb_t();
    pdb_t(const pdb_t&) = delete;
    pdb_t& operator=(const pdb_t&) = delete;

    bool loaded() const noexcept;
    std::optional<symbol_t> find_at(std::uint64_t addr) const;

private:
    struct impl_t;
    std::unique_ptr<impl_t> impl_;
};

}
