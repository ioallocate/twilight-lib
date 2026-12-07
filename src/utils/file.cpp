#include "utils/file.hpp"

#include <fstream>
#include <string>
#include <system_error>

namespace twilight::utils {

namespace {

[[noreturn]] void fail(const char* action, const std::filesystem::path& path) {
    throw std::system_error(std::make_error_code(std::errc::io_error),
                            std::string(action) + ": " + path.string());
}

}

std::vector<std::uint8_t> read_file(const std::filesystem::path& path) {
    std::ifstream in(path, std::ios::binary | std::ios::ate);
    if (!in)
        fail("cannot open", path);

    const auto size = static_cast<std::streamoff>(in.tellg());
    if (size < 0)
        fail("cannot determine size of", path);

    std::vector<std::uint8_t> bytes(static_cast<std::size_t>(size));
    in.seekg(0);
    if (!bytes.empty() &&
        !in.read(reinterpret_cast<char*>(bytes.data()), static_cast<std::streamsize>(bytes.size())))
        fail("cannot read", path);
    return bytes;
}

void write_file(const std::filesystem::path& path, std::span<const std::uint8_t> bytes) {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out)
        fail("cannot create", path);
    if (!bytes.empty())
        out.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
    out.close();
    if (!out)
        fail("cannot write", path);
}

}
