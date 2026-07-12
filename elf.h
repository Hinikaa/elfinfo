#pragma once

#include <cstdint>
#include <stdexcept>
#include <string>
#include <vector>

// ELF64 little-endian only -- the overwhelming common case on modern
// Linux (x86-64, AArch64). 32-bit and big-endian ELF are out of scope for
// what's meant to be a quick "what is this binary" tool, not a full
// binutils replacement.

struct ElfHeader {
	uint16_t type;
	uint16_t machine;
	uint64_t entry;
	uint64_t phoff;
	uint64_t shoff;
	uint16_t phnum;
	uint16_t shnum;
	uint16_t shstrndx;
};

struct SectionHeader {
	std::string name;
	uint32_t type;
	uint64_t flags;
	uint64_t addr;
	uint64_t offset;
	uint64_t size;
};

// Parses fields by explicit byte offset rather than overlaying a struct
// pointer on the buffer -- casting an Elf64_Ehdr* over raw bytes risks
// misaligned reads (undefined behavior) depending on where the buffer
// happens to land in memory. Throws std::runtime_error on anything that
// isn't a little-endian ELF64 file.
ElfHeader parse_elf_header(const std::vector<unsigned char> &data);

std::vector<SectionHeader> parse_section_headers(const std::vector<unsigned char> &data, const ElfHeader &header);

std::string type_name(uint16_t type);
std::string machine_name(uint16_t machine);
std::string section_type_name(uint32_t type);
