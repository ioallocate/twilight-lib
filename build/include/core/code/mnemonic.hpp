#pragma once

#include <cstdint>

namespace twilight {

enum class mnemonic_t : std::uint8_t {
    mov,
    movzx,
    lea,
    push,
    pop,
    add,
    sub,
    imul,
    xor_,
    and_,
    or_,
    inc,
    dec,
    cmp,
    test,
    pushfq,
    popfq,
    rdtsc,
    nop,
    ud2,
    ret,
    call,
    shl,
    shr,
    ror,
    neg,
    sar,
};

}
