#pragma once

#include <cstddef>
#include <string>

#include "core/errors.hpp"
#include "core/pe/enums.hpp"

namespace twilight::pe {

class parse_error_t : public error_t {
public:
    parse_error_t(parse_error_type_t type, std::size_t offset, const std::string& message)
        : error_t(message + " at offset " + std::to_string(offset)), type_(type), offset_(offset) {}

    parse_error_type_t type() const noexcept { return type_; }
    std::size_t offset() const noexcept { return offset_; }

private:
    parse_error_type_t type_;
    std::size_t offset_;
};

}
