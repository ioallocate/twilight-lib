#include <cstdint>
#include <span>
#include <string_view>
#include <vector>

#include "core/emitter.hpp"
#include "hash/hash.hpp"

namespace twilight::hash {

namespace {

constexpr std::uint32_t poly = 0xEDB88320u;

std::vector<std::uint8_t> le32(std::uint32_t v) {
    return {static_cast<std::uint8_t>(v), static_cast<std::uint8_t>(v >> 8),
            static_cast<std::uint8_t>(v >> 16), static_cast<std::uint8_t>(v >> 24)};
}

std::vector<std::uint8_t> crc32_host(std::span<const std::uint8_t> input) {
    std::uint32_t crc = 0xFFFFFFFFu;
    for (std::uint8_t b : input) {
        crc ^= b;
        for (int bit = 0; bit < 8; ++bit)
            crc = (crc >> 1) ^ (poly & (0u - (crc & 1u)));
    }
    return le32(crc ^ 0xFFFFFFFFu);
}

void emit_crc32(emitter_t* e, reg_t data, reg_t length, reg_t out) {
    e->handle_push(operand_t(reg_t::rbp));
    e->handle_mov(operand_t(reg_t::rbp), operand_t(reg_t::rsp));
    e->handle_sub(operand_t(reg_t::rsp), operand_t(32));
    e->handle_mov(emitter_t::handle_qword_ptr(emitter_t::handle_mem(reg_t::rbp, -8)), operand_t(data));
    e->handle_mov(emitter_t::handle_qword_ptr(emitter_t::handle_mem(reg_t::rbp, -16)), operand_t(length));
    e->handle_mov(emitter_t::handle_qword_ptr(emitter_t::handle_mem(reg_t::rbp, -24)), operand_t(out));

    e->handle_mov(operand_t(reg_t::r8), emitter_t::handle_qword_ptr(emitter_t::handle_mem(reg_t::rbp, -8)));
    e->handle_mov(operand_t(reg_t::r9), emitter_t::handle_qword_ptr(emitter_t::handle_mem(reg_t::rbp, -16)));
    e->handle_mov(emitter_t::handle_reg32(reg_t::rax), operand_t(-1));

    label_t* loop = e->handle_label();
    label_t* done = e->handle_label();
    e->handle_bind(loop);
    e->handle_test(operand_t(reg_t::r9), operand_t(reg_t::r9));
    e->handle_jz(done);
    e->handle_movzx(emitter_t::handle_reg32(reg_t::r10),
                    emitter_t::handle_byte_ptr(emitter_t::handle_mem(reg_t::r8, 0)));
    e->handle_xor(emitter_t::handle_reg32(reg_t::rax), emitter_t::handle_reg32(reg_t::r10));
    for (int bit = 0; bit < 8; ++bit) {
        e->handle_mov(emitter_t::handle_reg32(reg_t::r11), emitter_t::handle_reg32(reg_t::rax));
        e->handle_and(emitter_t::handle_reg32(reg_t::r11), operand_t(1));
        e->handle_neg(emitter_t::handle_reg32(reg_t::r11));
        e->handle_and(emitter_t::handle_reg32(reg_t::r11), operand_t(static_cast<std::int32_t>(poly)));
        e->handle_shr(emitter_t::handle_reg32(reg_t::rax), operand_t(1));
        e->handle_xor(emitter_t::handle_reg32(reg_t::rax), emitter_t::handle_reg32(reg_t::r11));
    }
    e->handle_inc(operand_t(reg_t::r8));
    e->handle_dec(operand_t(reg_t::r9));
    e->handle_jmp(loop);
    e->handle_bind(done);

    e->handle_xor(emitter_t::handle_reg32(reg_t::rax), operand_t(-1));
    e->handle_mov(operand_t(reg_t::r8), emitter_t::handle_qword_ptr(emitter_t::handle_mem(reg_t::rbp, -24)));
    e->handle_mov(emitter_t::handle_dword_ptr(emitter_t::handle_mem(reg_t::r8, 0)),
                  emitter_t::handle_reg32(reg_t::rax));
    e->handle_mov(operand_t(reg_t::rsp), operand_t(reg_t::rbp));
    e->handle_pop(operand_t(reg_t::rbp));
}

struct known_t {
    std::string_view input;
    std::uint32_t value;
};

constexpr known_t known[] = {
    {"", 0x00000000u},
    {"a", 0xE8B7BE43u},
    {"123456789", 0xCBF43926u},
    {"The quick brown fox jumps over the lazy dog", 0x414FA339u},
};

}

hash_impl_t initialize_crc32() {
    hash_impl_t impl;
    impl.spec = {hash_kind_t::crc32, 4};
    impl.host = crc32_host;
    impl.emit = emit_crc32;
    for (const known_t& k : known) {
        const auto* p = reinterpret_cast<const std::uint8_t*>(k.input.data());
        impl.vectors.push_back({std::vector<std::uint8_t>(p, p + k.input.size()), le32(k.value)});
    }
    return impl;
}

}
