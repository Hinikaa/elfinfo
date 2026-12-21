<div align="center">

<img src="logo.png" alt="elfinfo logo" width="110" />

<h1>elfinfo</h1>

<p>Fast, zero-dependency C++17 inspector for ELF32/ELF64 headers, segments, shared libraries, and binary security posture.</p>

<p>
  <a href="https://github.com/Hinikaa/elfinfo/actions/workflows/ci.yml"><img src="https://github.com/Hinikaa/elfinfo/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MITNC--1.0-red.svg?style=flat-square" alt="License: MITNC-1.0" /></a>
  <img src="https://img.shields.io/badge/C%2B%2B-17-7aa2f7?style=flat-square" alt="C++17" />
  <img src="https://img.shields.io/badge/platform-Linux-7dcfff?style=flat-square" alt="Linux" />
</p>

![elfinfo demo](demo.gif)

</div>

## What is elfinfo?

`elfinfo` is a single-binary ELF inspector written in portable C++17. Point it at any ELF32 or ELF64 executable, shared library, relocatable object, or core dump (little-endian or big-endian) to inspect its header layout, program segments, section table, `DT_NEEDED` dependencies, and security mitigations (`PIE`, `NX`, `RELRO`, and Stack Canary) in clean colorized tables or structured JSON.

It is built for quick triage at the terminal and scripted checks in CI — no `libelf`, no `binutils`, and no external runtime dependencies.

## Install

Requires a C++17 compiler (`g++` or `clang++`) and `make`.

```sh
git clone https://github.com/Hinikaa/elfinfo.git
cd elfinfo
make
sudo make install        # installs to /usr/local/bin/elfinfo (override with PREFIX=...)
```

Run the unit and CLI integration test suite:

```sh
make test
```

## Quick tour

Check binary security posture (`--security`):

```console
$ ./elfinfo --security ./elfinfo
File: ./elfinfo (ELF64, little-endian, DYN, x86-64)

Security Posture
  PIE           Enabled    ET_DYN + DF_1_PIE
  NX            Enabled    PT_GNU_STACK (non-executable)
  RELRO         Partial    PT_GNU_RELRO (lazy binding)
  Stack Canary  Enabled    __stack_chk_fail in .dynsym
  Symbols       Present    .symtab present
```

Inspect linked shared libraries and dynamic entries (`-d`):

```console
$ ./elfinfo -d ./elfinfo
File: ./elfinfo (ELF64, little-endian, DYN, x86-64)

Shared Libraries (4)
  • libstdc++.so.6
  • libm.so.6
  • libgcc_s.so.1
  • libc.so.6

Dynamic Entries (29)
  Tag             Value             Details
  NEEDED          0xa33             libstdc++.so.6
  NEEDED          0xa42             libm.so.6
  NEEDED          0xa4c             libgcc_s.so.1
  NEEDED          0xa5a             libc.so.6
  INIT            0x2000            
  FINI            0x14eb4           
  ...
```

List program headers (`-l`) or emit machine-readable JSON (`--security --json`):

```console
$ ./elfinfo -l ./elfinfo
Class:           ELF64 (little-endian)
Type:            DYN
Machine:         x86-64
Entry point:     0x70c0
Program headers: 15 (at offset 0x40)
Section headers: 33 (at offset 0x1dfb8)
Interpreter:     /lib64/ld-linux-x86-64.so.2

Program Headers (15)
  Type           Flags  Offset      VirtAddr        FileSiz     MemSiz      Align
  PHDR           R--    0x40        0x40            0x348       0x348       0x8
  INTERP         R--    0x3ac       0x3ac           0x1c        0x1c        0x1
  LOAD           R--    0x0         0x0             0x1f50      0x1f50      0x1000
  LOAD           R-X    0x2000      0x2000          0x12ec1     0x12ec1     0x1000
  ...
```

```console
$ ./elfinfo --security --json ./elfinfo
{
  "file": "./elfinfo",
  "header": {
    "class": "ELF64",
    "endianness": "little-endian",
    "osabi": "System V",
    "type": "DYN",
    "machine": "x86-64",
    "entry": "0x70c0",
    ...
  },
  "security": {
    "pie": "Enabled",
    "nx": "Enabled",
    "relro": "Partial",
    "canary": "Enabled",
    "stripped": false
  }
}
```

## Options & reference

| Flag | Description |
| --- | --- |
| `-l`, `--segments` | Show program headers (segments) |
| `-S`, `--sections` | Show section headers (default when no view flag is passed) |
| `-d`, `--dynamic` | Show dynamic section and `DT_NEEDED` shared libraries |
| `--security` | Show security posture (`PIE`, `NX`, `RELRO`, `Stack Canary`, symbol status) |
| `-a`, `--all` | Show header, security posture, segments, dynamic entries, and sections |
| `--json` | Emit structured JSON output |
| `--no-color` | Disable ANSI colors (also honors `NO_COLOR`) |
| `--color` | Force ANSI colors even when stdout is not a TTY |
| `-h`, `--help` | Show usage information and exit |
| `-v`, `--version` | Show version (`elfinfo 2.0.0`) and exit |

## What elfinfo doesn't do

`elfinfo` stays focused on fast structural inspection and security posture:

- No disassembly or instruction decoding (use `objdump` or `llvm-objdump`).
- No full relocation, DWARF debug info, or versioned symbol dumping (use `readelf`).
- No ELF patching, stripping, or binary modification — `elfinfo` is strictly read-only.
- No non-ELF formats (PE/COFF or Mach-O).

## How it compares

| Tool | Speed & footprint | Security posture | JSON output | Dependencies |
| --- | --- | --- | --- | --- |
| **`elfinfo`** | Single tiny C++17 binary | Built-in (`--security`) | Built-in (`--json`) | None |
| `readelf` | Full ELF suite | Manual (`-h -l -d -s`) | No | `binutils` |
| `checksec` | Shell / Python wrapper | Yes | Optional | `readelf` / `gdb` / `file` |
| `file` | Fast magic identification | Partial (PIE/stripped only) | No | `libmagic` |

## Under the hood

- **Explicit byte-offset decoding**: `elf.cpp` reads every header, segment, section, symbol, and dynamic field using explicit endian-aware byte shifts rather than casting `Elf32_Ehdr*` / `Elf64_Ehdr*` pointers over a raw buffer, avoiding misaligned-pointer undefined behavior and host-endian assumptions.
- **Bounds-checked & overflow-safe**: Every table offset, entry count, and string-table read is validated with overflow-safe arithmetic (`count <= (size - offset) / entsize`) before indexing, so truncated or fuzzed inputs throw a clean error instead of reading out of bounds.
- **Sectionless fallback for dynamic info**: Dynamic entries resolve `.dynstr` via `SHT_DYNAMIC`'s `sh_link`, `.dynstr` section lookup, or `DT_STRTAB` virtual-address translation through `PT_LOAD` segments when section headers are stripped.
- **Security heuristics**:
  - **PIE**: Checks `ET_DYN` with `DF_1_PIE` in `DT_FLAGS_1` or a `PT_INTERP` segment (`DSO` for shared libraries, `Disabled` for `ET_EXEC`).
  - **NX**: Inspects `PT_GNU_STACK` flags for `PF_X`.
  - **RELRO**: Checks `PT_GNU_RELRO` combined with `DT_BIND_NOW`, `DF_BIND_NOW`, or `DF_1_NOW`.
  - **Stack Canary**: Scans `SHT_DYNSYM` and `SHT_SYMTAB` string tables for `__stack_chk_fail` or `__stack_chk_guard`.

## License

[MIT + NO CLAUDE License (MITNC-1.0)](LICENSE) — permissive MIT-style terms for everyone except Anthropic, PBC and Claude (changed from MIT on 2026-12-21; prior commits remain under MIT).
