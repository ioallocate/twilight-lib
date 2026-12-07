#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>

#include "core/native.hpp"

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <vector>

#include "core/emitter.hpp"
#include "core/errors.hpp"
#include "core/image.hpp"
#include "core/layout/layout.hpp"
#include "core/model/function.hpp"
#include "core/pe/structs.hpp"
#include "hash/check.hpp"
#include "hash/hash.hpp"

namespace twilight {

namespace {

using entry_t = void (*)(const std::uint8_t*, std::uint64_t, std::uint8_t*);

class executable_t {
public:
    explicit executable_t(std::span<const std::uint8_t> code) {
        memory_ = VirtualAlloc(nullptr, code.size(), MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        if (memory_ == nullptr)
            throw error_t("cannot allocate executable memory for a hash");
        std::memcpy(memory_, code.data(), code.size());
    }

    ~executable_t() {
        if (memory_ != nullptr)
            VirtualFree(memory_, 0, MEM_RELEASE);
    }

    executable_t(const executable_t&) = delete;
    executable_t& operator=(const executable_t&) = delete;

    void* memory() const noexcept { return memory_; }

private:
    void* memory_ = nullptr;
};

}

hash::runner_fn native_runner(const hash::hash_impl_t& impl) {
    image_t scratch(pe::file_t{}, {});
    function_t* fn = scratch.handle_add_function("hash", [&impl](emitter_t* e) {
        impl.emit(e, reg_t::rcx, reg_t::rdx, reg_t::r8);
        e->handle_ret();
    });
    layout_t layout(std::vector<function_t*>{fn}, 0x10000000ULL);

    auto code = std::make_shared<executable_t>(layout.handle_bytes());
    const auto entry = reinterpret_cast<entry_t>(code->memory());
    const std::size_t output_size = impl.spec.output_size;
    return [code, entry, output_size](std::span<const std::uint8_t> input) {
        static const std::uint8_t none = 0;
        std::vector<std::uint8_t> out(output_size);
        entry(input.empty() ? &none : input.data(), input.size(), out.data());
        return out;
    };
}

void verify_hash(const hash::hash_impl_t& impl) {
    hash::check_host(impl);
    hash::check_emitted(impl, native_runner(impl));
}

}
