#pragma once

#include <cstdint>
#include <string>
#include <string_view>

namespace twilight {

class import_t {
public:
    import_t(std::string module, std::string name, std::uint16_t ordinal, bool by_ordinal, std::uint64_t iat_slot)
        : module_(std::move(module)), name_(std::move(name)), ordinal_(ordinal), by_ordinal_(by_ordinal),
          iat_slot_(iat_slot) {}

    std::string_view handle_module() const noexcept { return module_; }
    std::string_view handle_name() const noexcept { return name_; }
    std::uint16_t handle_ordinal() const noexcept { return ordinal_; }
    bool handle_is_by_ordinal() const noexcept { return by_ordinal_; }
    std::uint64_t handle_iat_slot() const noexcept { return iat_slot_; }

private:
    std::string module_;
    std::string name_;
    std::uint16_t ordinal_;
    bool by_ordinal_;
    std::uint64_t iat_slot_;
};

}
