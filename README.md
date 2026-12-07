# twilight-lib
A C++ library for reading, changing and writing x64 Windows PE files. Twilight speeds up and makes the process of creating bin2bin packers and obfuscators way easier, because the boilerplate is already written: PE parsing, disassembly, code emission, sections, functions and saving.

## Exclamation-mark

This library is a work in progress. It is not finished, audited or certified, so do not use it for production or security-critical work.

It works on x64 Windows PE files only. It is built with MSVC (Visual Studio 2026 Insiders, v145 toolset, C++ latest). Networking is on the todo list.

The hash checks and the native runner execute emitted machine code in the calling process. Only run them on code you trust.

A leaf function (one with no unwind data) can only be found through its PDB. The PDB must sit next to the executable, under the name the executable records.

Control Flow Guard binaries are refused on save.

Use this only on software you own or are authorized to test. There is no warranty, so check the output before you rely on it.

This library has been writing by claude.

## Question-mark

### Features

- PE reader and writer with validation, and atomic save
- Function discovery from `.pdata`, decoding and basic blocks
- Instruction handles with generation checks
- Emitter with labels, branch relaxation and layout
- New sections and new functions
- Whole-function replacement
- TLS callbacks
- Runtime feature slots and an API table through the import table
- Liveness: dead registers, live flags and scratch registers
- Unwind data for declared frames
- Byte-pattern markers
- Hashes: CRC32, FNV-1a and BLAKE3
- Native runner for emitted code

### Possibilities

These are not included in the library. The library provides the hooks to build them.

- Section encryption: encrypt section bytes with `handle_set_bytes`, and emit a decryptor as a TLS callback.
- Page encryption: decrypt pages at run time, changing their protection with `handle_call_api(api_t::virtual_protect, ...)`.
- Full VM protection: a lifter, bytecode and an interpreter, placed in new sections and functions.
- Decoys: emitted fake functions and dead branches, placed where liveness says it is safe.
- MBA, junk code and opaque predicates: rewritten instructions and inserted code, placed with `handle_dead_registers` and `handle_flags_live`.
- Anti-debug and anti-tamper checks, emitted as TLS callbacks or inside replaced functions.
### Reading and discovery

Functions come from the exception directory (`.pdata`). Each function's code is decoded with Zydis and split into basic blocks. Control flow the library cannot resolve is recorded rather than guessed.

### Editing

Edits go through handles. Each handle records the generation it was made in, so a stale handle throws instead of editing the wrong code. New code goes through the emitter, which handles labels, branch relaxation and layout. Sections, whole-function replacement and TLS callbacks are supported.

### Analysis

Liveness analysis reports dead registers, live flags and scratch registers at any point, so injected code can avoid clobbering state.

### Markers

You register a name and a byte pattern (hex bytes, `??` for any byte) in `load_options_t::markers`. The library reports every match that starts an instruction, widened to whole instructions. It has no marker scheme of its own.

### Saving and hashing

Saving writes a temporary file and renames it over the target, so a failed save leaves the original intact. The hashes are CRC32, FNV-1a and BLAKE3.

## Plus-Sign

Pull requests are open. The use of AI tools is encouraged and supported.

### Instructions

#### Mnemonic

Add the mnemonic to `src/core/code/mnemonic.hpp`.

#### Emitter

Add a `handle_` method in `src/core/emitter.hpp` and implement it in `src/core/emitter.cpp`, following the existing methods. If decoding or encoding needs special handling, change `src/core/code/decode.cpp` or `src/core/code/encode.cpp`.

#### Check

Check that the emitted bytes decode back to the same mnemonic and operands.

### Hashes

#### Implementation

Add the implementation in `src/hash/`, and register its kind in `hash_kind_t` in `src/hash/hash.hpp`.

#### Verification

Check that the host and emitted halves agree on test vectors.

### PE format

#### Fields

Add the field to `src/core/pe/structs.hpp` and its offset to `src/core/pe/offsets.hpp`. Then read it in `reader.cpp`, write it in `writer.cpp` and check it in `validate.cpp`, all in `src/core/pe/`.

#### Round trip

Check that an unedited file round-trips byte-identical.

### Markers

#### Pattern syntax

The syntax is in `src/utils/pattern.hpp`.

#### Your scheme

Give each marker unique bytes in your own code, then register its pattern in `load_options_t::markers`.

## Add

### Library

- [Zydis](https://github.com/zyantific/zydis), MIT: instruction decoding and encoding.
- [BLAKE3](https://github.com/BLAKE3-team/BLAKE3), CC0 1.0 or Apache 2.0 with the LLVM exception: hashing.
- DbgHelp, a Windows component that is loaded at runtime for PDB symbols.

### Development

- [Visual Studio](https://visualstudio.microsoft.com/downloads/), with the C++ toolset (v145) and MSBuild.
- [PowerShell](https://learn.microsoft.com/powershell/), for scripts.

## At

I'm crediting @pity and @crim for their help. @ioallocate is the author.