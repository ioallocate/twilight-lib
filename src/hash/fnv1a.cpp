#include <cstdint>
#include <span>
#include <string_view>
#include <vector>

#include "core/emitter.hpp"
#include "hash/hash.hpp"

namespace twilight::hash {

namespace {

constexpr std::uint32_t offset_basis = 0x811C9DC5u;
constexpr std::uint32_t prime = 0x01000193u;

std::vector<std::uint8_t> le32(std::uint32_t v) {
    return {static_cast<std::uint8_t>(v), static_cast<std::uint8_t>(v >> 8),
            static_cast<std::uint8_t>(v >> 16), static_cast<std::uint8_t>(v >> 24)};
}

std::vector<std::uint8_t> fnv1a_host(std::span<const std::uint8_t> input) {
    std::uint32_t h = offset_basis;
    for (std::uint8_t b : input) {
        h ^= b;
        h *= prime;
    }
    return le32(h);
}

void emit_fnv1a(emitter_t* e, reg_t data, reg_t length, reg_t out) {
    e->handle_push(operand_t(reg_t::rbp));
    e->handle_mov(operand_t(reg_t::rbp), operand_t(reg_t::rsp));
    e->handle_sub(operand_t(reg_t::rsp), operand_t(32));
    e->handle_mov(emitter_t::handle_qword_ptr(emitter_t::handle_mem(reg_t::rbp, -8)), operand_t(data));
    e->handle_mov(emitter_t::handle_qword_ptr(emitter_t::handle_mem(reg_t::rbp, -16)), operand_t(length));
    e->handle_mov(emitter_t::handle_qword_ptr(emitter_t::handle_mem(reg_t::rbp, -24)), operand_t(out));

    e->handle_mov(operand_t(reg_t::r8), emitter_t::handle_qword_ptr(emitter_t::handle_mem(reg_t::rbp, -8)));
    e->handle_mov(operand_t(reg_t::r9), emitter_t::handle_qword_ptr(emitter_t::handle_mem(reg_t::rbp, -16)));
    e->handle_mov(emitter_t::handle_reg32(reg_t::rax), operand_t(static_cast<std::int32_t>(offset_basis)));

    label_t* loop = e->handle_label();
    label_t* done = e->handle_label();
    e->handle_bind(loop);
    e->handle_test(operand_t(reg_t::r9), operand_t(reg_t::r9));
    e->handle_jz(done);
    e->handle_movzx(emitter_t::handle_reg32(reg_t::r10),
                    emitter_t::handle_byte_ptr(emitter_t::handle_mem(reg_t::r8, 0)));
    e->handle_xor(emitter_t::handle_reg32(reg_t::rax), emitter_t::handle_reg32(reg_t::r10));
    e->handle_mov(emitter_t::handle_reg32(reg_t::r11), operand_t(static_cast<std::int32_t>(prime)));
    e->handle_imul(emitter_t::handle_reg32(reg_t::rax), emitter_t::handle_reg32(reg_t::r11));
    e->handle_inc(operand_t(reg_t::r8));
    e->handle_dec(operand_t(reg_t::r9));
    e->handle_jmp(loop);
    e->handle_bind(done);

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
    {"", 0x811C9DC5u},
    {"a", 0xE40C292Cu},
    {"foobar", 0xBF9CF968u},
};

}

hash_impl_t initialize_fnv1a() {
    hash_impl_t impl;
    impl.spec = {hash_kind_t::fnv1a, 4};
    impl.host = fnv1a_host;
    impl.emit = emit_fnv1a;
    for (const known_t& k : known) {
        const auto* p = reinterpret_cast<const std::uint8_t*>(k.input.data());
        impl.vectors.push_back({std::vector<std::uint8_t>(p, p + k.input.size()), le32(k.value)});
    }
    return impl;
}

}
