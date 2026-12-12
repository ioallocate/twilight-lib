this is a small writeup to demonstrate writing a simple vm using the twilight-library.
this example shows the core usage of it.

the dummy and markers of finding the function to lift is excluded.

the function this writeup will lift is as follows:

```text
0000000140001010: 48 8D 04 11        lea         rax,[rcx+rdx]
0000000140001014: C3                 ret
```

this is a simple add function.

the vm lifts to two bytecode ops, 8 bytes total. an add from the `lea` and a `ret`.

first we define our bytecode format. each operand is 4 bytes and opcode a dest slot and 2 source slots.

```cpp
enum : std::uint8_t { OP_MOV, OP_ADD, OP_RET };

struct op_t {
    std::uint8_t op, dst, a, b;
};
```

this is the lifter, it turns each instruction of the function
into one op and halts at ret.

```cpp
std::vector<op_t> vm::lift(twilight::function_t* fn) {
    std::vector<op_t> ops;
    for (twilight::instruction_t* insn : fn->handle_instructions()) {
        const std::string_view m = insn->handle_mnemonic();
        if (m == "ret") {
            ops.push_back({OP_RET, idx(twilight::reg_t::rax), 0, 0});
            return ops;
        }
        const twilight::operand_t& d = *insn->handle_operand(0);
        const twilight::operand_t& s = *insn->handle_operand(1);
        if (m == "mov" && s.handle_is_register())
            ops.push_back({OP_MOV, idx(d.reg), idx(s.reg), 0});
        else if (m == "add" && s.handle_is_register())
            ops.push_back({OP_ADD, idx(d.reg), idx(d.reg), idx(s.reg)});
        else if (m == "lea" && s.handle_is_memory() && s.has_base && s.has_index)
            ops.push_back({OP_ADD, idx(d.reg), idx(s.base), idx(s.index)});
        else
            throw std::runtime_error("unsupported instruction: " + std::string(m));
    }
    throw std::runtime_error("the function has no ret");
}
```

now the interpreter, a basic fetch-decode-dispatch loop in machine code emitted with the library. rcx holds the bytecode and rdx holds the context.

```cpp
void emit_interp(twilight::emitter_t* e) {
    twilight::label_t* loop = e->handle_label();
    twilight::label_t* on_mov = e->handle_label();
    twilight::label_t* on_add = e->handle_label();
    twilight::label_t* on_ret = e->handle_label();

    e->handle_mov(twilight::operand_t(twilight::reg_t::r9), twilight::operand_t(twilight::reg_t::rcx));
    e->handle_mov(twilight::operand_t(twilight::reg_t::r10), twilight::operand_t(twilight::reg_t::rdx));

    e->handle_bind(loop);
    e->handle_movzx(twilight::emitter_t::handle_reg32(twilight::reg_t::rax), twilight::emitter_t::handle_byte_ptr(twilight::emitter_t::handle_mem(twilight::reg_t::r9, 0)));
    e->handle_movzx(twilight::emitter_t::handle_reg32(twilight::reg_t::r8), twilight::emitter_t::handle_byte_ptr(twilight::emitter_t::handle_mem(twilight::reg_t::r9, 1)));
    e->handle_movzx(twilight::emitter_t::handle_reg32(twilight::reg_t::r11), twilight::emitter_t::handle_byte_ptr(twilight::emitter_t::handle_mem(twilight::reg_t::r9, 2)));
    e->handle_movzx(twilight::emitter_t::handle_reg32(twilight::reg_t::rcx), twilight::emitter_t::handle_byte_ptr(twilight::emitter_t::handle_mem(twilight::reg_t::r9, 3)));
    e->handle_add(twilight::operand_t(twilight::reg_t::r9), twilight::operand_t(std::int64_t(4)));

    e->handle_cmp(twilight::emitter_t::handle_reg32(twilight::reg_t::rax), twilight::operand_t(std::int64_t(OP_MOV)));
    e->handle_jcc(twilight::condition_t::e, on_mov);
    e->handle_cmp(twilight::emitter_t::handle_reg32(twilight::reg_t::rax), twilight::operand_t(std::int64_t(OP_ADD)));
    e->handle_jcc(twilight::condition_t::e, on_add);
    e->handle_cmp(twilight::emitter_t::handle_reg32(twilight::reg_t::rax), twilight::operand_t(std::int64_t(OP_RET)));
    e->handle_jcc(twilight::condition_t::e, on_ret);
    e->handle_ud2();

    e->handle_bind(on_mov);
    e->handle_mov(twilight::operand_t(twilight::reg_t::rax), twilight::emitter_t::handle_qword_ptr(twilight::emitter_t::handle_index_ptr(twilight::reg_t::r10, twilight::reg_t::r11, 8)));
    e->handle_mov(twilight::emitter_t::handle_qword_ptr(twilight::emitter_t::handle_index_ptr(twilight::reg_t::r10, twilight::reg_t::r8, 8)), twilight::operand_t(twilight::reg_t::rax));
    e->handle_jmp(loop);

    e->handle_bind(on_add);
    e->handle_mov(twilight::operand_t(twilight::reg_t::rax), twilight::emitter_t::handle_qword_ptr(twilight::emitter_t::handle_index_ptr(twilight::reg_t::r10, twilight::reg_t::r11, 8)));
    e->handle_add(twilight::operand_t(twilight::reg_t::rax), twilight::emitter_t::handle_qword_ptr(twilight::emitter_t::handle_index_ptr(twilight::reg_t::r10, twilight::reg_t::rcx, 8)));
    e->handle_mov(twilight::emitter_t::handle_qword_ptr(twilight::emitter_t::handle_index_ptr(twilight::reg_t::r10, twilight::reg_t::r8, 8)), twilight::operand_t(twilight::reg_t::rax));
    e->handle_jmp(loop);

    e->handle_bind(on_ret);
    e->handle_mov(twilight::operand_t(twilight::reg_t::rax), twilight::emitter_t::handle_qword_ptr(twilight::emitter_t::handle_index_ptr(twilight::reg_t::r10, twilight::reg_t::r8, 8)));
    e->handle_ret();
}
```

lastly is the stub itself, it replaces the original function at its callsite
and stores the registers into the  context on the stack, calls the interpreter
with the bytecode address and returns the result in rax.

```cpp
void emit_stub(twilight::emitter_t* e, twilight::function_t* interp, twilight::section_t* code) {
    e->handle_push(twilight::operand_t(twilight::reg_t::rbp));
    e->handle_sub(twilight::operand_t(twilight::reg_t::rsp), twilight::operand_t(frame_bytes));
    for (std::uint8_t r = 0; r < 16; ++r)
        if (r != 4)
            e->handle_mov(at(twilight::reg_t::rsp, 8 * r), twilight::operand_t(static_cast<twilight::reg_t>(r)));
    e->handle_mov(twilight::operand_t(twilight::reg_t::rcx), twilight::emitter_t::handle_section_addr(code));
    e->handle_lea(twilight::operand_t(twilight::reg_t::rdx), twilight::emitter_t::handle_mem(twilight::reg_t::rsp, 0));
    e->handle_call_function(interp);
    e->handle_add(twilight::operand_t(twilight::reg_t::rsp), twilight::operand_t(frame_bytes));
    e->handle_pop(twilight::operand_t(twilight::reg_t::rbp));
    e->handle_ret();
}
```

this is the main part of the protector, main finds the export
and loads the function. It then lifts the function, adds the bytecode as a section, adds the interpreter, replaces the body and saves everything.

```cpp
const auto image = twilight::disassemble(std::filesystem::path(argv[1]));
twilight::function_t* fn = image->handle_function_at(addr);
if (fn == nullptr) {
    fn = image->handle_load_function(addr, size_to_ret + 1, argv[3]);
    twilight::analysis::build_blocks(*image, *fn);
}
const auto code = encode(lift(fn));
twilight::section_t* bytecode = image->handle_add_section(".vm", code, twilight::section_flags_t::read);
twilight::section_t* space = image->handle_add_section(".vmcode", std::vector<std::uint8_t>(4096, 0),
    twilight::section_flags_t::read | twilight::section_flags_t::write | twilight::section_flags_t::execute);
image->handle_set_space(space);   // save writes the interpreter and the stub here; it fails if 4096 is too small
twilight::function_t* interp = image->handle_add_function("vm_interp", [](twilight::emitter_t* e) { emit_interp(e); });
fn->handle_set_frame(frame);
fn->handle_replace_body([&](twilight::emitter_t* e) { emit_stub(e, interp, bytecode); });
image->handle_save(std::filesystem::path(argv[2]));
```

size_to_ret is the offset of the first 0xC3 byte after the export, which is the leaf fn's bounds. The full loop that finds it in the file.
