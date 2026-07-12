# elfinfo

ELF header and section table lister.

## Overview

ELF64 little-endian only -- the overwhelming common case on modern Linux
(x86-64, AArch64). This isn't trying to replace `readelf`; it's a quick
"what is this binary" tool: type, machine, entry point, and the section
table with names, types, addresses, offsets, and sizes.

Fields are parsed by explicit byte offset rather than overlaying an
`Elf64_Ehdr*` on the raw buffer -- casting a struct pointer over
arbitrary bytes risks a misaligned read (undefined behavior) depending on
where the buffer happens to land in memory.

## Install

```
make
```

## Usage

```
./elfinfo <path>
```

## Example

```
$ ./elfinfo /bin/ls
Type:        DYN
Machine:     x86-64
Entry point: 0x54f0
Program headers: 14 (at offset 0x40)
Section headers: 28 (at offset 0x273a8)

Name                 Type       Address      Offset     Size
.text                PROGBITS   0x3040       0x3040     104547
...
```

Verified field-for-field against `readelf -h` / `readelf -SW` output on
real system binaries during development.

## Notes

- 32-bit ELF and big-endian ELF are explicitly rejected with an error
  rather than silently misparsed.
- No symbol table dumping, no relocation parsing, no disassembly -- header
  and section table only.

## License

MIT, see `LICENSE`.
