#include "core/code/zydis_bridge.hpp"

#include <Zydis/Zydis.h>

namespace twilight::code::bridge {

namespace {

const ZydisDecoder& long_mode_decoder() {
    static const ZydisDecoder decoder = [] {
        ZydisDecoder d{};
        ZydisDecoderInit(&d, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);
        return d;
    }();
    return decoder;
}

bool decode_full(std::span<const std::uint8_t> bytes, ZydisDecodedInstruction& insn,
                 ZydisDecodedOperand (&operands)[ZYDIS_MAX_OPERAND_COUNT]) {
    if (bytes.empty())
        return false;
    return ZYAN_SUCCESS(ZydisDecoderDecodeFull(&long_mode_decoder(), bytes.data(), bytes.size(), &insn, operands));
}

constexpr ZydisRegister kGpr64[16] = {
    ZYDIS_REGISTER_RAX, ZYDIS_REGISTER_RCX, ZYDIS_REGISTER_RDX, ZYDIS_REGISTER_RBX,
    ZYDIS_REGISTER_RSP, ZYDIS_REGISTER_RBP, ZYDIS_REGISTER_RSI, ZYDIS_REGISTER_RDI,
    ZYDIS_REGISTER_R8,  ZYDIS_REGISTER_R9,  ZYDIS_REGISTER_R10, ZYDIS_REGISTER_R11,
    ZYDIS_REGISTER_R12, ZYDIS_REGISTER_R13, ZYDIS_REGISTER_R14, ZYDIS_REGISTER_R15,
};

constexpr ZydisRegister kGpr32[16] = {
    ZYDIS_REGISTER_EAX,  ZYDIS_REGISTER_ECX,  ZYDIS_REGISTER_EDX,  ZYDIS_REGISTER_EBX,
    ZYDIS_REGISTER_ESP,  ZYDIS_REGISTER_EBP,  ZYDIS_REGISTER_ESI,  ZYDIS_REGISTER_EDI,
    ZYDIS_REGISTER_R8D,  ZYDIS_REGISTER_R9D,  ZYDIS_REGISTER_R10D, ZYDIS_REGISTER_R11D,
    ZYDIS_REGISTER_R12D, ZYDIS_REGISTER_R13D, ZYDIS_REGISTER_R14D, ZYDIS_REGISTER_R15D,
};

constexpr ZydisRegister kGpr16[16] = {
    ZYDIS_REGISTER_AX,  ZYDIS_REGISTER_CX,  ZYDIS_REGISTER_DX,  ZYDIS_REGISTER_BX,
    ZYDIS_REGISTER_SP,  ZYDIS_REGISTER_BP,  ZYDIS_REGISTER_SI,  ZYDIS_REGISTER_DI,
    ZYDIS_REGISTER_R8W, ZYDIS_REGISTER_R9W, ZYDIS_REGISTER_R10W, ZYDIS_REGISTER_R11W,
    ZYDIS_REGISTER_R12W, ZYDIS_REGISTER_R13W, ZYDIS_REGISTER_R14W, ZYDIS_REGISTER_R15W,
};

constexpr ZydisRegister kGpr8[16] = {
    ZYDIS_REGISTER_AL,  ZYDIS_REGISTER_CL,  ZYDIS_REGISTER_DL,  ZYDIS_REGISTER_BL,
    ZYDIS_REGISTER_SPL, ZYDIS_REGISTER_BPL, ZYDIS_REGISTER_SIL, ZYDIS_REGISTER_DIL,
    ZYDIS_REGISTER_R8B, ZYDIS_REGISTER_R9B, ZYDIS_REGISTER_R10B, ZYDIS_REGISTER_R11B,
    ZYDIS_REGISTER_R12B, ZYDIS_REGISTER_R13B, ZYDIS_REGISTER_R14B, ZYDIS_REGISTER_R15B,
};

bool map_gpr(ZydisRegister reg, reg_t& out, std::uint16_t& bits) {
    if (reg == ZYDIS_REGISTER_AH || reg == ZYDIS_REGISTER_BH || reg == ZYDIS_REGISTER_CH ||
        reg == ZYDIS_REGISTER_DH)
        return false;
    const ZydisRegister largest = ZydisRegisterGetLargestEnclosing(ZYDIS_MACHINE_MODE_LONG_64, reg);
    for (std::size_t i = 0; i < 16; ++i) {
        if (kGpr64[i] == largest) {
            out = static_cast<reg_t>(i);
            bits = ZydisRegisterGetWidth(ZYDIS_MACHINE_MODE_LONG_64, reg);
            return true;
        }
    }
    return false;
}

ZydisRegister to_zydis_register(reg_t r, std::uint16_t bits, bool& ok) {
    const auto index = static_cast<std::size_t>(r);
    ok = true;
    switch (bits) {
    case 64: return kGpr64[index];
    case 32: return kGpr32[index];
    case 16: return kGpr16[index];
    case 8: return kGpr8[index];
    default:
        ok = false;
        return ZYDIS_REGISTER_NONE;
    }
}

segment_t map_segment(ZydisRegister reg) {
    switch (reg) {
    case ZYDIS_REGISTER_FS: return segment_t::fs;
    case ZYDIS_REGISTER_GS: return segment_t::gs;
    default: return segment_t::none;
    }
}

ZydisInstructionAttributes segment_prefix(segment_t segment) {
    switch (segment) {
    case segment_t::es: return ZYDIS_ATTRIB_HAS_SEGMENT_ES;
    case segment_t::cs: return ZYDIS_ATTRIB_HAS_SEGMENT_CS;
    case segment_t::ss: return ZYDIS_ATTRIB_HAS_SEGMENT_SS;
    case segment_t::ds: return ZYDIS_ATTRIB_HAS_SEGMENT_DS;
    case segment_t::fs: return ZYDIS_ATTRIB_HAS_SEGMENT_FS;
    case segment_t::gs: return ZYDIS_ATTRIB_HAS_SEGMENT_GS;
    default: return 0;
    }
}

operand_t convert_operand(const ZydisDecodedOperand& op) {
    operand_t out{};
    out.size = op.size;
    switch (op.type) {
    case ZYDIS_OPERAND_TYPE_REGISTER: {
        reg_t r{};
        std::uint16_t bits = 0;
        if (map_gpr(op.reg.value, r, bits)) {
            out.type = operand_type_t::reg;
            out.reg = r;
            out.size = bits;
        } else {
            out.type = operand_type_t::other;
        }
        break;
    }
    case ZYDIS_OPERAND_TYPE_IMMEDIATE:
        out.type = operand_type_t::imm;
        out.value = op.imm.is_signed ? static_cast<std::int64_t>(op.imm.value.s)
                                     : static_cast<std::int64_t>(op.imm.value.u);
        break;
    case ZYDIS_OPERAND_TYPE_MEMORY: {
        out.type = operand_type_t::mem;
        out.segment = map_segment(op.mem.segment);
        out.has_displacement = op.mem.disp.size != 0;
        out.value = op.mem.disp.value;
        out.scale = static_cast<std::uint8_t>(op.mem.scale);
        if (op.mem.base == ZYDIS_REGISTER_RIP) {
            out.rip_relative = true;
        } else if (op.mem.base != ZYDIS_REGISTER_NONE) {
            reg_t r{};
            std::uint16_t bits = 0;
            if (map_gpr(op.mem.base, r, bits)) {
                out.has_base = true;
                out.base = r;
            } else {
                out.type = operand_type_t::other;
            }
        }
        if (op.mem.index != ZYDIS_REGISTER_NONE) {
            reg_t r{};
            std::uint16_t bits = 0;
            if (map_gpr(op.mem.index, r, bits)) {
                out.has_index = true;
                out.index = r;
            } else {
                out.type = operand_type_t::other;
            }
        }
        break;
    }
    default:
        out.type = operand_type_t::other;
        break;
    }
    return out;
}

ZydisMnemonic map_mnemonic(mnemonic_t m) {
    switch (m) {
    case mnemonic_t::mov: return ZYDIS_MNEMONIC_MOV;
    case mnemonic_t::movzx: return ZYDIS_MNEMONIC_MOVZX;
    case mnemonic_t::lea: return ZYDIS_MNEMONIC_LEA;
    case mnemonic_t::push: return ZYDIS_MNEMONIC_PUSH;
    case mnemonic_t::pop: return ZYDIS_MNEMONIC_POP;
    case mnemonic_t::add: return ZYDIS_MNEMONIC_ADD;
    case mnemonic_t::sub: return ZYDIS_MNEMONIC_SUB;
    case mnemonic_t::imul: return ZYDIS_MNEMONIC_IMUL;
    case mnemonic_t::xor_: return ZYDIS_MNEMONIC_XOR;
    case mnemonic_t::and_: return ZYDIS_MNEMONIC_AND;
    case mnemonic_t::or_: return ZYDIS_MNEMONIC_OR;
    case mnemonic_t::inc: return ZYDIS_MNEMONIC_INC;
    case mnemonic_t::dec: return ZYDIS_MNEMONIC_DEC;
    case mnemonic_t::cmp: return ZYDIS_MNEMONIC_CMP;
    case mnemonic_t::test: return ZYDIS_MNEMONIC_TEST;
    case mnemonic_t::pushfq: return ZYDIS_MNEMONIC_PUSHFQ;
    case mnemonic_t::popfq: return ZYDIS_MNEMONIC_POPFQ;
    case mnemonic_t::rdtsc: return ZYDIS_MNEMONIC_RDTSC;
    case mnemonic_t::nop: return ZYDIS_MNEMONIC_NOP;
    case mnemonic_t::ud2: return ZYDIS_MNEMONIC_UD2;
    case mnemonic_t::ret: return ZYDIS_MNEMONIC_RET;
    case mnemonic_t::call: return ZYDIS_MNEMONIC_CALL;
    case mnemonic_t::shl: return ZYDIS_MNEMONIC_SHL;
    case mnemonic_t::shr: return ZYDIS_MNEMONIC_SHR;
    case mnemonic_t::ror: return ZYDIS_MNEMONIC_ROR;
    case mnemonic_t::neg: return ZYDIS_MNEMONIC_NEG;
    case mnemonic_t::sar: return ZYDIS_MNEMONIC_SAR;
    }
    return ZYDIS_MNEMONIC_INVALID;
}

ZydisOperandSizeHint size_hint(std::uint16_t bits) {
    switch (bits) {
    case 8: return ZYDIS_OPERAND_SIZE_HINT_8;
    case 16: return ZYDIS_OPERAND_SIZE_HINT_16;
    case 32: return ZYDIS_OPERAND_SIZE_HINT_32;
    case 64: return ZYDIS_OPERAND_SIZE_HINT_64;
    default: return ZYDIS_OPERAND_SIZE_HINT_NONE;
    }
}

bool condition_of(ZydisMnemonic mnemonic, condition_t& out) {
    switch (mnemonic) {
    case ZYDIS_MNEMONIC_JO: out = condition_t::o; return true;
    case ZYDIS_MNEMONIC_JNO: out = condition_t::no; return true;
    case ZYDIS_MNEMONIC_JB: out = condition_t::b; return true;
    case ZYDIS_MNEMONIC_JNB: out = condition_t::ae; return true;
    case ZYDIS_MNEMONIC_JZ: out = condition_t::e; return true;
    case ZYDIS_MNEMONIC_JNZ: out = condition_t::ne; return true;
    case ZYDIS_MNEMONIC_JBE: out = condition_t::be; return true;
    case ZYDIS_MNEMONIC_JNBE: out = condition_t::a; return true;
    case ZYDIS_MNEMONIC_JS: out = condition_t::s; return true;
    case ZYDIS_MNEMONIC_JNS: out = condition_t::ns; return true;
    case ZYDIS_MNEMONIC_JP: out = condition_t::p; return true;
    case ZYDIS_MNEMONIC_JNP: out = condition_t::np; return true;
    case ZYDIS_MNEMONIC_JL: out = condition_t::l; return true;
    case ZYDIS_MNEMONIC_JNL: out = condition_t::ge; return true;
    case ZYDIS_MNEMONIC_JLE: out = condition_t::le; return true;
    case ZYDIS_MNEMONIC_JNLE: out = condition_t::g; return true;
    default: return false;
    }
}

constexpr std::uint32_t flags_bit = 1u << 16;
constexpr std::uint32_t arithmetic_flags = ZYDIS_CPUFLAG_CF | ZYDIS_CPUFLAG_PF | ZYDIS_CPUFLAG_AF |
                                           ZYDIS_CPUFLAG_ZF | ZYDIS_CPUFLAG_SF | ZYDIS_CPUFLAG_OF;

int gpr_index(ZydisRegister reg) {
    if (reg == ZYDIS_REGISTER_NONE)
        return -1;
    const ZydisRegister largest = ZydisRegisterGetLargestEnclosing(ZYDIS_MACHINE_MODE_LONG_64, reg);
    for (int i = 0; i < 16; ++i)
        if (kGpr64[i] == largest)
            return i;
    return -1;
}

void add_read(reg_effects_t& e, ZydisRegister reg) {
    const int index = gpr_index(reg);
    if (index >= 0)
        e.use |= 1u << index;
}

void add_register(reg_effects_t& e, ZydisRegister reg, ZydisOperandActions actions) {
    const int index = gpr_index(reg);
    if (index < 0)
        return;
    const std::uint32_t bit = 1u << index;
    if ((actions & ZYDIS_OPERAND_ACTION_MASK_READ) != 0)
        e.use |= bit;
    const bool full = ZydisRegisterGetWidth(ZYDIS_MACHINE_MODE_LONG_64, reg) >= 32;
    if ((actions & ZYDIS_OPERAND_ACTION_WRITE) != 0 && full)
        e.def |= bit;
    else if ((actions & ZYDIS_OPERAND_ACTION_MASK_WRITE) != 0)
        e.use |= bit;
}

reg_effects_t effects_of(const ZydisDecodedInstruction& insn, const ZydisDecodedOperand* ops) {
    reg_effects_t e;
    for (ZyanU8 i = 0; i < insn.operand_count; ++i) {
        const ZydisDecodedOperand& op = ops[i];
        if (op.type == ZYDIS_OPERAND_TYPE_REGISTER)
            add_register(e, op.reg.value, op.actions);
        else if (op.type == ZYDIS_OPERAND_TYPE_MEMORY) {
            add_read(e, op.mem.base);
            add_read(e, op.mem.index);
        }
    }

    if (insn.cpu_flags != nullptr) {
        const ZydisAccessedFlags& f = *insn.cpu_flags;
        const ZyanU32 written = f.modified | f.set_0 | f.set_1 | f.undefined;
        if (f.tested != 0)
            e.use |= flags_bit;
        if ((written & arithmetic_flags) == arithmetic_flags)
            e.def |= flags_bit;
    }

    if (insn.meta.category == ZYDIS_CATEGORY_CALL) {
        constexpr std::uint32_t args = (1u << 1) | (1u << 2) | (1u << 8) | (1u << 9);
        constexpr std::uint32_t volatile_regs = (1u << 0) | (1u << 1) | (1u << 2) | (1u << 8) | (1u << 9) |
                                                (1u << 10) | (1u << 11);
        e.use |= args;
        e.def |= volatile_regs | flags_bit;
    }
    return e;
}

void fill_info(const ZydisDecodedInstruction& insn, const ZydisDecodedOperand* ops, std::uint64_t address,
               insn_info_t& info) {
    for (ZyanU8 i = 0; i < insn.operand_count_visible; ++i)
        info.operands.push_back(convert_operand(ops[i]));

    if (insn.mnemonic == ZYDIS_MNEMONIC_INT3 || insn.mnemonic == ZYDIS_MNEMONIC_UD2) {
        info.branch = branch_type_t::trap;
        return;
    }

    switch (insn.meta.category) {
    case ZYDIS_CATEGORY_RET:
        info.branch = branch_type_t::ret;
        return;
    case ZYDIS_CATEGORY_UNCOND_BR:
        info.branch = branch_type_t::jump;
        break;
    case ZYDIS_CATEGORY_COND_BR:
        info.branch = branch_type_t::conditional;
        info.has_condition = condition_of(insn.mnemonic, info.condition);
        break;
    case ZYDIS_CATEGORY_CALL:
        info.branch = branch_type_t::call;
        break;
    default:
        return;
    }

    if (insn.operand_count_visible == 0)
        return;
    const ZydisDecodedOperand& first = ops[0];
    if (first.type == ZYDIS_OPERAND_TYPE_REGISTER || first.type == ZYDIS_OPERAND_TYPE_MEMORY) {
        info.indirect = true;
    } else if (first.type == ZYDIS_OPERAND_TYPE_IMMEDIATE && first.imm.is_relative) {
        ZyanU64 target = 0;
        if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&insn, &first, address, &target))) {
            info.relative = true;
            info.target = target;
        }
    }
}

}

bool decode_raw(std::span<const std::uint8_t> bytes, std::uint64_t address, raw_decode_t& out) {
    ZydisDecodedInstruction insn{};
    ZydisDecodedOperand operands[ZYDIS_MAX_OPERAND_COUNT]{};
    if (!decode_full(bytes, insn, operands))
        return false;

    out.length = insn.length;
    const char* name = ZydisMnemonicGetString(insn.mnemonic);
    out.mnemonic = name != nullptr ? name : "";
    out.info = insn_info_t{};
    out.info.effects = effects_of(insn, operands);
    fill_info(insn, operands, address, out.info);
    return true;
}

std::vector<std::uint8_t> reencode(std::span<const std::uint8_t> bytes, std::uint64_t address) {
    ZydisDecodedInstruction insn{};
    ZydisDecodedOperand operands[ZYDIS_MAX_OPERAND_COUNT]{};
    if (!decode_full(bytes, insn, operands))
        return {};

    for (ZyanU8 i = 0; i < insn.operand_count_visible; ++i) {
        if (operands[i].type == ZYDIS_OPERAND_TYPE_IMMEDIATE && operands[i].imm.is_relative)
            return {};
        if (operands[i].type == ZYDIS_OPERAND_TYPE_MEMORY && operands[i].mem.base == ZYDIS_REGISTER_RIP)
            return {};
    }

    ZydisEncoderRequest request{};
    if (!ZYAN_SUCCESS(ZydisEncoderDecodedInstructionToEncoderRequest(
            &insn, operands, insn.operand_count_visible, &request)))
        return {};

    std::uint8_t buffer[ZYDIS_MAX_INSTRUCTION_LENGTH]{};
    ZyanUSize length = sizeof(buffer);
    if (!ZYAN_SUCCESS(ZydisEncoderEncodeInstructionAbsolute(&request, buffer, &length, address)))
        return {};

    return std::vector<std::uint8_t>(buffer, buffer + length);
}

std::vector<std::uint8_t> encode_general(mnemonic_t mnemonic, std::span<const operand_t> operands,
                                         std::uint16_t size_bits) {
    ZydisEncoderRequest request{};
    request.machine_mode = ZYDIS_MACHINE_MODE_LONG_64;
    request.mnemonic = map_mnemonic(mnemonic);
    request.address_size_hint = ZYDIS_ADDRESS_SIZE_HINT_64;
    request.operand_size_hint = size_hint(size_bits);
    request.allowed_encodings = ZYDIS_ENCODABLE_ENCODING_LEGACY;
    request.operand_count = static_cast<ZyanU8>(operands.size());

    for (std::size_t i = 0; i < operands.size(); ++i) {
        const operand_t& op = operands[i];
        ZydisEncoderOperand& enc = request.operands[i];
        bool ok = true;
        switch (op.type) {
        case operand_type_t::reg:
            enc.type = ZYDIS_OPERAND_TYPE_REGISTER;
            enc.reg.value = to_zydis_register(op.reg, op.size, ok);
            if (!ok)
                return {};
            break;
        case operand_type_t::imm:
            enc.type = ZYDIS_OPERAND_TYPE_IMMEDIATE;
            enc.imm.u = static_cast<std::uint64_t>(op.value);
            break;
        case operand_type_t::mem:
            enc.type = ZYDIS_OPERAND_TYPE_MEMORY;
            if (op.rip_relative) {
                enc.mem.base = ZYDIS_REGISTER_RIP;
            } else if (op.has_base) {
                enc.mem.base = to_zydis_register(op.base, 64, ok);
            } else {
                enc.mem.base = ZYDIS_REGISTER_NONE;
            }
            if (op.has_index) {
                enc.mem.index = to_zydis_register(op.index, 64, ok);
                enc.mem.scale = op.scale;
            } else {
                enc.mem.index = ZYDIS_REGISTER_NONE;
                enc.mem.scale = 0;
            }
            if (!ok)
                return {};
            enc.mem.displacement = op.value;
            enc.mem.size = static_cast<ZyanU16>((op.size != 0 ? op.size : size_bits) / 8);
            request.prefixes |= segment_prefix(op.segment);
            break;
        default:
            return {};
        }
    }

    std::uint8_t buffer[ZYDIS_MAX_INSTRUCTION_LENGTH]{};
    ZyanUSize length = sizeof(buffer);
    if (!ZYAN_SUCCESS(ZydisEncoderEncodeInstruction(&request, buffer, &length)))
        return {};
    return std::vector<std::uint8_t>(buffer, buffer + length);
}

std::size_t rip_displacement_offset(std::span<const std::uint8_t> bytes) {
    ZydisDecodedInstruction insn{};
    ZydisDecodedOperand operands[ZYDIS_MAX_OPERAND_COUNT]{};
    if (!decode_full(bytes, insn, operands))
        return no_displacement;
    for (ZyanU8 i = 0; i < insn.operand_count_visible; ++i) {
        if (operands[i].type == ZYDIS_OPERAND_TYPE_MEMORY && operands[i].mem.base == ZYDIS_REGISTER_RIP)
            return insn.raw.disp.offset;
    }
    return no_displacement;
}

}
