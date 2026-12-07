#include "core/model/instruction.hpp"

#include <utility>

#include "core/errors.hpp"
#include "core/model/function.hpp"

namespace twilight {

instruction_t::instruction_t(function_t* function, decoded_t decoded)
    : function_(function), generation_(function->handle_generation()), decoded_(std::move(decoded)) {}

void instruction_t::check_valid() const {
    if (generation_ != function_->handle_generation())
        throw stale_handle_error_t("instruction handle is stale: its function was changed");
}

std::uint64_t instruction_t::handle_addr() const {
    check_valid();
    return decoded_.address;
}

std::size_t instruction_t::handle_length() const {
    check_valid();
    return decoded_.bytes.size();
}

std::span<const std::uint8_t> instruction_t::handle_bytes() const {
    check_valid();
    return decoded_.bytes;
}

decoded_t instruction_t::handle_decoded() const {
    check_valid();
    return decoded_;
}

basic_block_t* instruction_t::handle_block() const {
    check_valid();
    return block_;
}

std::string_view instruction_t::handle_mnemonic() const {
    check_valid();
    return decoded_.mnemonic;
}

bool instruction_t::handle_is_add() const {
    return handle_mnemonic() == "add";
}

bool instruction_t::handle_is_xor() const {
    return handle_mnemonic() == "xor";
}

bool instruction_t::handle_is_mov_imm() const {
    check_valid();
    return decoded_.mnemonic == "mov" && decoded_.info.operands.size() == 2 &&
           decoded_.info.operands[1].type == operand_type_t::imm;
}

const insn_info_t& instruction_t::handle_info() const {
    check_valid();
    return decoded_.info;
}

std::size_t instruction_t::handle_operand_count() const {
    check_valid();
    return decoded_.info.operands.size();
}

const operand_t* instruction_t::handle_operand(std::size_t index) const {
    check_valid();
    if (index >= decoded_.info.operands.size())
        return nullptr;
    return &decoded_.info.operands[index];
}

}
