#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>
#include <vector>

#include "blake3.h"
#include "core/emitter.hpp"
#include "hash/hash.hpp"
#include "utils/hex.hpp"

namespace twilight::hash {

namespace {

struct blake3_known_t {
    std::size_t length;
    std::string_view hash_hex;
};

#include "hash/blake3_vectors.inc"

constexpr std::uint32_t iv[8] = {0x6A09E667u, 0xBB67AE85u, 0x3C6EF372u, 0xA54FF53Au,
                                 0x510E527Fu, 0x9B05688Cu, 0x1F83D9ABu, 0x5BE0CD19u};
constexpr std::array<int, 16> msg_permutation = {2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8};

constexpr std::uint32_t flag_chunk_start = 1;
constexpr std::uint32_t flag_chunk_end = 2;
constexpr std::uint32_t flag_parent = 4;
constexpr std::uint32_t flag_root = 8;
constexpr std::uint64_t chunk_len = 1024;
constexpr int stack_entries = 32;

constexpr int s_data = -8;
constexpr int s_len = -16;
constexpr int s_out = -24;
constexpr int s_remain = -32;
constexpr int s_chunk_ptr = -40;
constexpr int s_chunk_idx = -48;
constexpr int s_chunk_len = -56;
constexpr int s_cur = -64;
constexpr int s_block_off = -72;
constexpr int s_block_len = -80;
constexpr int s_flags = -88;
constexpr int s_is_last = -96;
constexpr int s_total = -104;
constexpr int s_depth = -112;
constexpr int cv = -144;
constexpr int d_cv = -176;
constexpr int d_blk = -240;
constexpr int d_counter = -248;
constexpr int d_len = -256;
constexpr int d_flags = -264;
constexpr int blk = -328;
constexpr int c_cv = -360;
constexpr int c_counter = -368;
constexpr int c_blen = -376;
constexpr int c_flags = -384;
constexpr int st = -448;
constexpr int stack_base = -1472;
constexpr int frame_size = 1472;

std::vector<std::uint8_t> blake3_host(std::span<const std::uint8_t> input) {
    static const std::uint8_t none = 0;
    blake3_hasher hasher;
    blake3_hasher_init(&hasher);
    blake3_hasher_update(&hasher, input.empty() ? &none : input.data(), input.size());
    std::vector<std::uint8_t> out(BLAKE3_OUT_LEN);
    blake3_hasher_finalize(&hasher, out.data(), out.size());
    return out;
}

operand_t frame_qword(int disp) {
    return emitter_t::handle_qword_ptr(emitter_t::handle_mem(reg_t::rbp, disp));
}

operand_t frame_dword(int disp) {
    return emitter_t::handle_dword_ptr(emitter_t::handle_mem(reg_t::rbp, disp));
}

operand_t eax_op() {
    return emitter_t::handle_reg32(reg_t::rax);
}

void copy_dwords(emitter_t* e, int dst, int src, int count) {
    for (int i = 0; i < count; ++i) {
        e->handle_mov(eax_op(), frame_dword(src + 4 * i));
        e->handle_mov(frame_dword(dst + 4 * i), eax_op());
    }
}

void set_dwords(emitter_t* e, int dst, const std::uint32_t* words, int count) {
    for (int i = 0; i < count; ++i)
        e->handle_mov(frame_dword(dst + 4 * i), operand_t(static_cast<std::int32_t>(words[i])));
}

void emit_g(emitter_t* e, int a, int b, int c, int d, int x, int y) {
    auto w = [](int i) { return frame_dword(st + 4 * i); };
    auto m = [](int j) { return frame_dword(blk + 4 * j); };
    e->handle_mov(eax_op(), w(a));
    e->handle_add(eax_op(), w(b));
    e->handle_add(eax_op(), m(x));
    e->handle_mov(w(a), eax_op());
    e->handle_mov(eax_op(), w(d));
    e->handle_xor(eax_op(), w(a));
    e->handle_ror(eax_op(), operand_t(16));
    e->handle_mov(w(d), eax_op());
    e->handle_mov(eax_op(), w(c));
    e->handle_add(eax_op(), w(d));
    e->handle_mov(w(c), eax_op());
    e->handle_mov(eax_op(), w(b));
    e->handle_xor(eax_op(), w(c));
    e->handle_ror(eax_op(), operand_t(12));
    e->handle_mov(w(b), eax_op());
    e->handle_mov(eax_op(), w(a));
    e->handle_add(eax_op(), w(b));
    e->handle_add(eax_op(), m(y));
    e->handle_mov(w(a), eax_op());
    e->handle_mov(eax_op(), w(d));
    e->handle_xor(eax_op(), w(a));
    e->handle_ror(eax_op(), operand_t(8));
    e->handle_mov(w(d), eax_op());
    e->handle_mov(eax_op(), w(c));
    e->handle_add(eax_op(), w(d));
    e->handle_mov(w(c), eax_op());
    e->handle_mov(eax_op(), w(b));
    e->handle_xor(eax_op(), w(c));
    e->handle_ror(eax_op(), operand_t(7));
    e->handle_mov(w(b), eax_op());
}

void emit_compress_body(emitter_t* e) {
    copy_dwords(e, st, c_cv, 8);
    set_dwords(e, st + 32, iv, 4);
    e->handle_mov(eax_op(), frame_dword(c_counter));
    e->handle_mov(frame_dword(st + 48), eax_op());
    e->handle_mov(eax_op(), frame_dword(c_counter + 4));
    e->handle_mov(frame_dword(st + 52), eax_op());
    e->handle_mov(eax_op(), frame_dword(c_blen));
    e->handle_mov(frame_dword(st + 56), eax_op());
    e->handle_mov(eax_op(), frame_dword(c_flags));
    e->handle_mov(frame_dword(st + 60), eax_op());

    std::array<int, 16> m{};
    for (int i = 0; i < 16; ++i)
        m[i] = i;
    for (int round = 0; round < 7; ++round) {
        emit_g(e, 0, 4, 8, 12, m[0], m[1]);
        emit_g(e, 1, 5, 9, 13, m[2], m[3]);
        emit_g(e, 2, 6, 10, 14, m[4], m[5]);
        emit_g(e, 3, 7, 11, 15, m[6], m[7]);
        emit_g(e, 0, 5, 10, 15, m[8], m[9]);
        emit_g(e, 1, 6, 11, 12, m[10], m[11]);
        emit_g(e, 2, 7, 8, 13, m[12], m[13]);
        emit_g(e, 3, 4, 9, 14, m[14], m[15]);
        std::array<int, 16> next{};
        for (int i = 0; i < 16; ++i)
            next[i] = m[msg_permutation[i]];
        m = next;
    }

    for (int i = 0; i < 8; ++i) {
        e->handle_mov(eax_op(), frame_dword(st + 4 * i));
        e->handle_xor(eax_op(), frame_dword(st + 4 * (i + 8)));
        e->handle_mov(frame_dword(st + 4 * i), eax_op());
    }
    for (int i = 0; i < 8; ++i) {
        e->handle_mov(eax_op(), frame_dword(st + 4 * (i + 8)));
        e->handle_xor(eax_op(), frame_dword(c_cv + 4 * i));
        e->handle_mov(frame_dword(st + 4 * (i + 8)), eax_op());
    }
}

void emit_blake3(emitter_t* e, reg_t data, reg_t length, reg_t out) {
    label_t* chunk_loop = e->handle_label();
    label_t* big_chunk = e->handle_label();
    label_t* chunk_ready = e->handle_label();
    label_t* block_loop = e->handle_label();
    label_t* blen_ok = e->handle_label();
    label_t* copy_loop = e->handle_label();
    label_t* copy_done = e->handle_label();
    label_t* no_start = e->handle_label();
    label_t* not_end = e->handle_label();
    label_t* compress_block = e->handle_label();
    label_t* merge_loop = e->handle_label();
    label_t* merge_done = e->handle_label();
    label_t* chunks_done = e->handle_label();
    label_t* reduce_loop = e->handle_label();
    label_t* reduce_done = e->handle_label();
    label_t* trap = e->handle_label();
    label_t* compress = e->handle_label();
    label_t* end = e->handle_label();

    e->handle_push(operand_t(reg_t::rbp));
    e->handle_mov(operand_t(reg_t::rbp), operand_t(reg_t::rsp));
    e->handle_sub(operand_t(reg_t::rsp), operand_t(frame_size));
    e->handle_mov(frame_qword(s_data), operand_t(data));
    e->handle_mov(frame_qword(s_len), operand_t(length));
    e->handle_mov(frame_qword(s_out), operand_t(out));
    e->handle_mov(operand_t(reg_t::rax), frame_qword(s_len));
    e->handle_mov(frame_qword(s_remain), operand_t(reg_t::rax));
    e->handle_mov(operand_t(reg_t::rax), frame_qword(s_data));
    e->handle_mov(frame_qword(s_chunk_ptr), operand_t(reg_t::rax));
    e->handle_mov(frame_qword(s_chunk_idx), operand_t(0));
    e->handle_mov(frame_qword(s_depth), operand_t(0));

    e->handle_bind(chunk_loop);
    e->handle_mov(operand_t(reg_t::rax), frame_qword(s_remain));
    e->handle_cmp(operand_t(reg_t::rax), operand_t(static_cast<std::int64_t>(chunk_len)));
    e->handle_jcc(condition_t::a, big_chunk);
    e->handle_mov(frame_qword(s_chunk_len), operand_t(reg_t::rax));
    e->handle_mov(frame_qword(s_is_last), operand_t(1));
    e->handle_jmp(chunk_ready);
    e->handle_bind(big_chunk);
    e->handle_mov(frame_qword(s_chunk_len), operand_t(static_cast<std::int64_t>(chunk_len)));
    e->handle_mov(frame_qword(s_is_last), operand_t(0));

    e->handle_bind(chunk_ready);
    set_dwords(e, cv, iv, 8);
    e->handle_mov(frame_qword(s_block_off), operand_t(0));
    e->handle_mov(operand_t(reg_t::rax), frame_qword(s_chunk_ptr));
    e->handle_mov(frame_qword(s_cur), operand_t(reg_t::rax));

    e->handle_bind(block_loop);
    e->handle_mov(operand_t(reg_t::rax), frame_qword(s_chunk_len));
    e->handle_sub(operand_t(reg_t::rax), frame_qword(s_block_off));
    e->handle_mov(operand_t(reg_t::rcx), operand_t(64));
    e->handle_cmp(operand_t(reg_t::rax), operand_t(reg_t::rcx));
    e->handle_jcc(condition_t::be, blen_ok);
    e->handle_mov(operand_t(reg_t::rax), operand_t(reg_t::rcx));
    e->handle_bind(blen_ok);
    e->handle_mov(frame_qword(s_block_len), operand_t(reg_t::rax));

    for (int k = 0; k < 8; ++k)
        e->handle_mov(frame_qword(blk + 8 * k), operand_t(0));
    e->handle_mov(operand_t(reg_t::r8), frame_qword(s_cur));
    e->handle_lea(operand_t(reg_t::rdx), emitter_t::handle_mem(reg_t::rbp, blk));
    e->handle_mov(operand_t(reg_t::rcx), operand_t(0));
    e->handle_bind(copy_loop);
    e->handle_cmp(operand_t(reg_t::rcx), frame_qword(s_block_len));
    e->handle_jcc(condition_t::ae, copy_done);
    e->handle_movzx(eax_op(), emitter_t::handle_byte_ptr(emitter_t::handle_index_ptr(reg_t::r8, reg_t::rcx, 1)));
    e->handle_mov(emitter_t::handle_byte_ptr(emitter_t::handle_index_ptr(reg_t::rdx, reg_t::rcx, 1)),
                  emitter_t::handle_reg8(reg_t::rax));
    e->handle_inc(operand_t(reg_t::rcx));
    e->handle_jmp(copy_loop);
    e->handle_bind(copy_done);

    e->handle_mov(frame_qword(s_flags), operand_t(0));
    e->handle_mov(operand_t(reg_t::rax), frame_qword(s_block_off));
    e->handle_test(operand_t(reg_t::rax), operand_t(reg_t::rax));
    e->handle_jcc(condition_t::ne, no_start);
    e->handle_mov(frame_qword(s_flags), operand_t(static_cast<std::int64_t>(flag_chunk_start)));
    e->handle_bind(no_start);
    e->handle_mov(operand_t(reg_t::rax), frame_qword(s_block_off));
    e->handle_add(operand_t(reg_t::rax), operand_t(64));
    e->handle_cmp(operand_t(reg_t::rax), frame_qword(s_chunk_len));
    e->handle_jcc(condition_t::b, not_end);
    e->handle_or(frame_qword(s_flags), operand_t(static_cast<std::int64_t>(flag_chunk_end)));
    e->handle_bind(not_end);

    e->handle_mov(operand_t(reg_t::rax), frame_qword(s_is_last));
    e->handle_test(operand_t(reg_t::rax), operand_t(reg_t::rax));
    e->handle_jcc(condition_t::e, compress_block);
    e->handle_mov(operand_t(reg_t::rax), frame_qword(s_flags));
    e->handle_test(operand_t(reg_t::rax), operand_t(static_cast<std::int64_t>(flag_chunk_end)));
    e->handle_jcc(condition_t::e, compress_block);
    copy_dwords(e, d_cv, cv, 8);
    copy_dwords(e, d_blk, blk, 16);
    e->handle_mov(operand_t(reg_t::rax), frame_qword(s_chunk_idx));
    e->handle_mov(frame_qword(d_counter), operand_t(reg_t::rax));
    e->handle_mov(operand_t(reg_t::rax), frame_qword(s_block_len));
    e->handle_mov(frame_qword(d_len), operand_t(reg_t::rax));
    e->handle_mov(operand_t(reg_t::rax), frame_qword(s_flags));
    e->handle_mov(frame_qword(d_flags), operand_t(reg_t::rax));
    e->handle_jmp(chunks_done);

    e->handle_bind(compress_block);
    copy_dwords(e, c_cv, cv, 8);
    e->handle_mov(operand_t(reg_t::rax), frame_qword(s_chunk_idx));
    e->handle_mov(frame_qword(c_counter), operand_t(reg_t::rax));
    e->handle_mov(operand_t(reg_t::rax), frame_qword(s_block_len));
    e->handle_mov(frame_qword(c_blen), operand_t(reg_t::rax));
    e->handle_mov(operand_t(reg_t::rax), frame_qword(s_flags));
    e->handle_mov(frame_qword(c_flags), operand_t(reg_t::rax));
    e->handle_call(compress);
    copy_dwords(e, cv, st, 8);

    e->handle_add(frame_qword(s_cur), operand_t(64));
    e->handle_add(frame_qword(s_block_off), operand_t(64));
    e->handle_mov(operand_t(reg_t::rax), frame_qword(s_block_off));
    e->handle_cmp(operand_t(reg_t::rax), frame_qword(s_chunk_len));
    e->handle_jcc(condition_t::b, block_loop);

    e->handle_mov(operand_t(reg_t::rax), frame_qword(s_chunk_idx));
    e->handle_add(operand_t(reg_t::rax), operand_t(1));
    e->handle_mov(frame_qword(s_total), operand_t(reg_t::rax));
    e->handle_bind(merge_loop);
    e->handle_mov(operand_t(reg_t::rax), frame_qword(s_total));
    e->handle_test(operand_t(reg_t::rax), operand_t(1));
    e->handle_jcc(condition_t::ne, merge_done);
    e->handle_mov(operand_t(reg_t::rax), frame_qword(s_depth));
    e->handle_sub(operand_t(reg_t::rax), operand_t(1));
    e->handle_mov(frame_qword(s_depth), operand_t(reg_t::rax));
    e->handle_shl(operand_t(reg_t::rax), operand_t(5));
    e->handle_lea(operand_t(reg_t::rdx), emitter_t::handle_mem(reg_t::rbp, stack_base));
    e->handle_add(operand_t(reg_t::rdx), operand_t(reg_t::rax));
    for (int i = 0; i < 8; ++i) {
        e->handle_mov(eax_op(), emitter_t::handle_dword_ptr(emitter_t::handle_mem(reg_t::rdx, 4 * i)));
        e->handle_mov(frame_dword(blk + 4 * i), eax_op());
    }
    copy_dwords(e, blk + 32, cv, 8);
    set_dwords(e, c_cv, iv, 8);
    e->handle_mov(frame_qword(c_counter), operand_t(0));
    e->handle_mov(frame_qword(c_blen), operand_t(64));
    e->handle_mov(frame_qword(c_flags), operand_t(static_cast<std::int64_t>(flag_parent)));
    e->handle_call(compress);
    copy_dwords(e, cv, st, 8);
    e->handle_mov(operand_t(reg_t::rax), frame_qword(s_total));
    e->handle_shr(operand_t(reg_t::rax), operand_t(1));
    e->handle_mov(frame_qword(s_total), operand_t(reg_t::rax));
    e->handle_jmp(merge_loop);
    e->handle_bind(merge_done);

    e->handle_mov(operand_t(reg_t::rax), frame_qword(s_depth));
    e->handle_cmp(operand_t(reg_t::rax), operand_t(stack_entries));
    e->handle_jcc(condition_t::ae, trap);
    e->handle_shl(operand_t(reg_t::rax), operand_t(5));
    e->handle_lea(operand_t(reg_t::rdx), emitter_t::handle_mem(reg_t::rbp, stack_base));
    e->handle_add(operand_t(reg_t::rdx), operand_t(reg_t::rax));
    for (int i = 0; i < 8; ++i) {
        e->handle_mov(eax_op(), frame_dword(cv + 4 * i));
        e->handle_mov(emitter_t::handle_dword_ptr(emitter_t::handle_mem(reg_t::rdx, 4 * i)), eax_op());
    }
    e->handle_add(frame_qword(s_depth), operand_t(1));

    e->handle_mov(operand_t(reg_t::rax), frame_qword(s_chunk_ptr));
    e->handle_add(operand_t(reg_t::rax), operand_t(static_cast<std::int64_t>(chunk_len)));
    e->handle_mov(frame_qword(s_chunk_ptr), operand_t(reg_t::rax));
    e->handle_mov(operand_t(reg_t::rax), frame_qword(s_remain));
    e->handle_sub(operand_t(reg_t::rax), operand_t(static_cast<std::int64_t>(chunk_len)));
    e->handle_mov(frame_qword(s_remain), operand_t(reg_t::rax));
    e->handle_add(frame_qword(s_chunk_idx), operand_t(1));
    e->handle_jmp(chunk_loop);

    e->handle_bind(chunks_done);
    e->handle_bind(reduce_loop);
    e->handle_mov(operand_t(reg_t::rax), frame_qword(s_depth));
    e->handle_test(operand_t(reg_t::rax), operand_t(reg_t::rax));
    e->handle_jcc(condition_t::e, reduce_done);
    copy_dwords(e, blk, d_blk, 16);
    copy_dwords(e, c_cv, d_cv, 8);
    e->handle_mov(operand_t(reg_t::rax), frame_qword(d_counter));
    e->handle_mov(frame_qword(c_counter), operand_t(reg_t::rax));
    e->handle_mov(operand_t(reg_t::rax), frame_qword(d_len));
    e->handle_mov(frame_qword(c_blen), operand_t(reg_t::rax));
    e->handle_mov(operand_t(reg_t::rax), frame_qword(d_flags));
    e->handle_mov(frame_qword(c_flags), operand_t(reg_t::rax));
    e->handle_call(compress);
    e->handle_mov(operand_t(reg_t::rax), frame_qword(s_depth));
    e->handle_sub(operand_t(reg_t::rax), operand_t(1));
    e->handle_mov(frame_qword(s_depth), operand_t(reg_t::rax));
    e->handle_shl(operand_t(reg_t::rax), operand_t(5));
    e->handle_lea(operand_t(reg_t::rdx), emitter_t::handle_mem(reg_t::rbp, stack_base));
    e->handle_add(operand_t(reg_t::rdx), operand_t(reg_t::rax));
    for (int i = 0; i < 8; ++i) {
        e->handle_mov(eax_op(), emitter_t::handle_dword_ptr(emitter_t::handle_mem(reg_t::rdx, 4 * i)));
        e->handle_mov(frame_dword(blk + 4 * i), eax_op());
    }
    copy_dwords(e, blk + 32, st, 8);
    set_dwords(e, d_cv, iv, 8);
    copy_dwords(e, d_blk, blk, 16);
    e->handle_mov(frame_qword(d_counter), operand_t(0));
    e->handle_mov(frame_qword(d_len), operand_t(64));
    e->handle_mov(frame_qword(d_flags), operand_t(static_cast<std::int64_t>(flag_parent)));
    e->handle_jmp(reduce_loop);

    e->handle_bind(reduce_done);
    copy_dwords(e, blk, d_blk, 16);
    copy_dwords(e, c_cv, d_cv, 8);
    e->handle_mov(operand_t(reg_t::rax), frame_qword(d_counter));
    e->handle_mov(frame_qword(c_counter), operand_t(reg_t::rax));
    e->handle_mov(operand_t(reg_t::rax), frame_qword(d_len));
    e->handle_mov(frame_qword(c_blen), operand_t(reg_t::rax));
    e->handle_mov(operand_t(reg_t::rax), frame_qword(d_flags));
    e->handle_or(operand_t(reg_t::rax), operand_t(static_cast<std::int64_t>(flag_root)));
    e->handle_mov(frame_qword(c_flags), operand_t(reg_t::rax));
    e->handle_call(compress);
    e->handle_mov(operand_t(reg_t::rdx), frame_qword(s_out));
    for (int i = 0; i < 8; ++i) {
        e->handle_mov(eax_op(), frame_dword(st + 4 * i));
        e->handle_mov(emitter_t::handle_dword_ptr(emitter_t::handle_mem(reg_t::rdx, 4 * i)), eax_op());
    }
    e->handle_mov(operand_t(reg_t::rsp), operand_t(reg_t::rbp));
    e->handle_pop(operand_t(reg_t::rbp));
    e->handle_jmp(end);

    e->handle_bind(trap);
    e->handle_ud2();

    e->handle_bind(compress);
    emit_compress_body(e);
    e->handle_ret();

    e->handle_bind(end);
}

}

hash_impl_t initialize_blake3() {
    hash_impl_t impl;
    impl.spec = {hash_kind_t::blake3, BLAKE3_OUT_LEN};
    impl.host = blake3_host;
    impl.emit = emit_blake3;
    for (const blake3_known_t& k : blake3_known_vectors) {
        std::vector<std::uint8_t> input(k.length);
        for (std::size_t i = 0; i < input.size(); ++i)
            input[i] = static_cast<std::uint8_t>(i % 251);
        impl.vectors.push_back({std::move(input), utils::from_hex(k.hash_hex)});
    }
    return impl;
}

}
