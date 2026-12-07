#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <stdexcept>
#include <string_view>
#include <vector>

namespace twilight::utils {

struct byte_pattern_t {
    std::vector<std::uint8_t> bytes;
    std::vector<bool> care;

    static byte_pattern_t parse(std::string_view text) {
        auto nibble = [](char c) -> int {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            if (c >= 'A' && c <= 'F') return c - 'A' + 10;
            return -1;
        };
        byte_pattern_t out;
        std::size_t i = 0;
        while (i < text.size()) {
            if (text[i] == ' ') {
                ++i;
                continue;
            }
            if (i + 2 > text.size() || (i + 2 < text.size() && text[i + 2] != ' '))
                throw std::invalid_argument("a byte pattern is hex bytes separated by spaces");
            const std::string_view pair = text.substr(i, 2);
            if (pair == "??") {
                out.bytes.push_back(0);
                out.care.push_back(false);
            } else {
                const int hi = nibble(pair[0]);
                const int lo = nibble(pair[1]);
                if (hi < 0 || lo < 0)
                    throw std::invalid_argument("a byte pattern byte is two hex digits or ??");
                out.bytes.push_back(static_cast<std::uint8_t>(hi * 16 + lo));
                out.care.push_back(true);
            }
            i += 2;
        }
        if (out.bytes.empty())
            throw std::invalid_argument("a byte pattern is empty");
        return out;
    }

    std::size_t size() const noexcept { return bytes.size(); }

    bool matches_at(std::span<const std::uint8_t> data, std::size_t at) const noexcept {
        if (at + bytes.size() > data.size())
            return false;
        for (std::size_t k = 0; k < bytes.size(); ++k)
            if (care[k] && data[at + k] != bytes[k])
                return false;
        return true;
    }
};

}
