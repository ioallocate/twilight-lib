twilight-lib

* A C++ library for reading, changing and writing x64 Windows PE files. It removes the boilerplate of a bin2bin protector (PE parsing, disassembly, code emission, sections, functions, saving), so you get a working protector much faster.

Exclamation-mark

* Work in progress. Not audited or certified. Do not use it for production or security-critical work.
* Windows x64 PE files only, built with MSVC (Visual Studio 2026 Insiders, v145 toolset, C++ latest).
* Linking: you link the library yourself. Put twilight.lib (Release) or twilight_debug.lib (Debug) in your project folder or on your LIB path.
* The hash checks and native runner execute emitted machine code in the calling process. Only run them on code you trust.
* A leaf function (no unwind data) is found only through its PDB, which must sit next to the executable under the name the executable records.
* Control Flow Guard binaries are refused on save.
* Todo: networking.

Question-mark

* Finds functions from the exception directory (.pdata), decodes them with Zydis and splits them into basic blocks.
* Edits go through handles. A stale handle throws instead of editing the wrong code.
* New code goes through the emitter: labels, branch relaxation, layout, sections, function replacement and TLS callbacks.
* Liveness analysis reports dead registers, live flags and scratch registers, so injected code can avoid clobbering state.
* Saving writes a temporary file and renames it over the target, so a failed save leaves the original intact.
* Byte patterns: register a name and a pattern (hex bytes, ?? for any byte). The library reports each match that starts an instruction.
* Hashes: CRC32, FNV-1a and BLAKE3.
* Build: msbuild twilight.sln /p:Configuration=Release /p:Platform=x64 (or Debug). Outputs go to build/release and build/debug, headers to build/include.

Tilde-mark

* Code virtualizers and obfuscators that lift marked functions to custom bytecode.
* Anti-tamper checks that hash code at run time.

Dot

* Use this only on software you own or are authorized to test.
* No warranty. Check the output before you rely on it.
* Pull requests are open. The use of AI tools is encouraged and supported.

At

* @ioallocate: author.
* @pity and @crim: thank you for your help.

Add

* Zydis (MIT): https://github.com/zyantific/zydis
* BLAKE3 (CC0 1.0 or Apache 2.0 with the LLVM exception): https://github.com/BLAKE3-team/BLAKE3
* DbgHelp (Windows), loaded at runtime.

Plus-Sign

Instructions
* Add the mnemonic to src/core/code/mnemonic.hpp and a handle_ method in src/core/emitter.hpp and src/core/emitter.cpp.
* Check that the emitted bytes decode back to the same mnemonic and operands.

Hashes
* Add the implementation in src/hash/ and register it in hash_kind_t and src/hash/hash.hpp.
* Check that the host and emitted halves agree on test vectors.

PE format
* Add the field to src/core/pe/structs.hpp and src/core/pe/offsets.hpp, then read it in reader.cpp, write it in writer.cpp and check it in validate.cpp.
* Check that an unedited file round-trips byte-identical.

* This library has been writing by claude.

Markers
* The pattern syntax is in src/utils/pattern.hpp.
* Give each marker unique bytes in your own code, and register its pattern in load_options_t::markers.
