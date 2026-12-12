# twilight-lib
A C++ library for reading, changing and writing x64 Windows PE files. It removes the boilerplate of bin2bin packers and obfuscators.

look at the ideas of what this library can be used for! ->


[a small vm writeup](ideas/small_vm.md)


## Exclamation-mark

* x64 Windows PE files only, built with MSVC (Visual Studio 2026 Insiders, v145 toolset, C++ latest).
* Networking is on the todo list.
* The hash checks and the native runner execute emitted code in the calling process. Run them only on code you trust.
* Leaf functions (no unwind data) are found only through their PDB, which must sit next to the executable under the name the executable records.
* A function that cannot be analysed (bytes that do not decode, an instruction that crosses its end, or a runtime function entry with no extent) is skipped. It keeps no blocks, the rest of the image still loads, and `handle_is_skipped()` says which functions were skipped.
* Control Flow Guard binaries are refused on save.
* Use this only on software you own or are authorized to test. There is no warranty.
* This library has been writing by claude.

## Question-mark

### How do i start with it?

Its really simple!

```
const auto image = twilight::disassemble(input bytes/path);
```

You start by calling this function, it will return a smart pointer.
This function takes a path aswell as bytes of a pe.

to now work on the given file, you should read trough the libraries current api set to get familiar with your purpose of using it:

[api-set](api-set.md)

Once your program is done with the passed in file you can export it by:

```
image->handle_save(std::filesystem::path(output path));
```

reference the new pe's name directly in the export path.

thats it!.

### Features

* PE reader and writer with validation and atomic save
* Function discovery from `.pdata`, decoding and basic blocks
* Instruction handles with generation checks
* Emitter with labels, branch relaxation and layout
* New functions, whole-function replacement and TLS callbacks, written into a section you designate with `handle_set_space`. Save never creates a section.
* Sections from the input file can be rewritten in place, and bytes can be inserted at their end, within the room the file leaves (`handle_section_limit`).
* `handle_grow_section` grows a section from the input file, and rebases the tables, relocations, RIP-relative operands, branches and jump tables that move with it. It refuses what it cannot rebase yet: exception handlers other than `__C_specific_handler`, managed code, a growing relocation table, and short branches that no longer reach. `handle_new_address` maps addresses from before the grow.
* Runtime feature slots and an API table through the import table
* Liveness: dead registers, live flags and scratch registers
* Unwind data for declared frames
* Resources: read, set, find and remove, written into the space on save
* Byte-pattern markers
* Hashes: CRC32, FNV-1a and BLAKE3
* Native runner for emitted code

### Possibilities

Not included. The library provides the hooks to build them.

* Section encryption with `handle_set_bytes` and a TLS-callback decryptor
* Page encryption with `handle_call_api(api_t::virtual_protect, ...)`
* Full VM protection: lifter, bytecode and interpreter
* Decoys: fake functions and dead branches
* MBA, junk code and opaque predicates
* Anti-debug and anti-tamper checks
* Basically whatever you can think of

## Plus-Sign

Pull requests are open. The use of AI tools is encouraged and supported.

### Instructions

* Mnemonic: add it to `src/core/code/mnemonic.hpp`.
* Emitter: add a `handle_` method in `src/core/emitter.hpp` and `src/core/emitter.cpp`.
* Check that the emitted bytes decode back to the same mnemonic and operands.

### Hashes

* Add the implementation in `src/hash/`, and register it in `hash_kind_t` in `src/hash/hash.hpp`.
* Check that the host and emitted halves agree on test vectors.

### PE format

* Add the field to `src/core/pe/structs.hpp` and `src/core/pe/offsets.hpp`, then read, write and validate it in `src/core/pe/`.
* Check that an unedited file round-trips byte-identical.

### Markers

* The pattern syntax is in `src/utils/pattern.hpp`.
* Give each marker unique bytes in your own code, then register its pattern in `load_options_t::markers`.

## Add

### Library

* [Zydis](https://github.com/zyantific/zydis), MIT
* [BLAKE3](https://github.com/BLAKE3-team/BLAKE3), CC0 1.0 or Apache 2.0 with the LLVM exception
* DbgHelp, loaded at runtime

### Development

* [Visual Studio](https://visualstudio.microsoft.com/downloads/), with the v145 toolset and MSBuild
* [PowerShell](https://learn.microsoft.com/powershell/)

## At

I'm crediting @pity and @crim for their help. @ioallocate is the author.
