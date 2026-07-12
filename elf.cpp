#include "elf.h"

#include <cstring>
#include <unordered_map>

namespace {

uint16_t read_u16(const std::vector<unsigned char> &data, size_t offset) {
	if (offset + 2 > data.size()) throw std::runtime_error("truncated file");
	uint16_t value;
	std::memcpy(&value, data.data() + offset, 2);
	return value;  // host is little-endian on every realistic target for this tool
}

uint32_t read_u32(const std::vector<unsigned char> &data, size_t offset) {
	if (offset + 4 > data.size()) throw std::runtime_error("truncated file");
	uint32_t value;
	std::memcpy(&value, data.data() + offset, 4);
	return value;
}

uint64_t read_u64(const std::vector<unsigned char> &data, size_t offset) {
	if (offset + 8 > data.size()) throw std::runtime_error("truncated file");
	uint64_t value;
	std::memcpy(&value, data.data() + offset, 8);
	return value;
}

}  // namespace

ElfHeader parse_elf_header(const std::vector<unsigned char> &data) {
	if (data.size() < 64) {
		throw std::runtime_error("file too small to be an ELF64 header");
	}
	if (!(data[0] == 0x7f && data[1] == 'E' && data[2] == 'L' && data[3] == 'F')) {
		throw std::runtime_error("not an ELF file (bad magic)");
	}
	if (data[4] != 2) {
		throw std::runtime_error("not ELF64 (this tool doesn't support 32-bit ELF)");
	}
	if (data[5] != 1) {
		throw std::runtime_error("not little-endian (this tool doesn't support big-endian ELF)");
	}

	ElfHeader header;
	header.type = read_u16(data, 16);
	header.machine = read_u16(data, 18);
	header.entry = read_u64(data, 24);
	header.phoff = read_u64(data, 32);
	header.shoff = read_u64(data, 40);
	header.phnum = read_u16(data, 56);
	header.shnum = read_u16(data, 60);
	header.shstrndx = read_u16(data, 62);
	return header;
}

std::vector<SectionHeader> parse_section_headers(const std::vector<unsigned char> &data, const ElfHeader &header) {
	std::vector<SectionHeader> sections;
	const size_t entsize = 64;  // Elf64_Shdr is fixed at 64 bytes

	// section names live in the shstrtab section, whose index is shstrndx;
	// read that section's own header first to find where its string data is
	size_t strtab_hdr_off = header.shoff + static_cast<size_t>(header.shstrndx) * entsize;
	uint64_t strtab_offset = read_u64(data, strtab_hdr_off + 24);

	for (uint16_t i = 0; i < header.shnum; i++) {
		size_t off = header.shoff + static_cast<size_t>(i) * entsize;
		SectionHeader section;
		uint32_t name_offset = read_u32(data, off + 0);
		section.type = read_u32(data, off + 4);
		section.flags = read_u64(data, off + 8);
		section.addr = read_u64(data, off + 16);
		section.offset = read_u64(data, off + 24);
		section.size = read_u64(data, off + 32);

		size_t name_pos = strtab_offset + name_offset;
		std::string name;
		while (name_pos < data.size() && data[name_pos] != 0) {
			name += static_cast<char>(data[name_pos]);
			name_pos++;
		}
		section.name = name;

		sections.push_back(section);
	}
	return sections;
}

std::string type_name(uint16_t type) {
	static const std::unordered_map<uint16_t, std::string> names = {
		{0, "NONE"}, {1, "REL"}, {2, "EXEC"}, {3, "DYN"}, {4, "CORE"},
	};
	auto it = names.find(type);
	return it != names.end() ? it->second : "UNKNOWN";
}

std::string machine_name(uint16_t machine) {
	static const std::unordered_map<uint16_t, std::string> names = {
		{0x03, "x86"}, {0x3e, "x86-64"}, {0x28, "ARM"}, {0xb7, "AArch64"},
		{0x08, "MIPS"}, {0x14, "PowerPC"}, {0xf3, "RISC-V"},
	};
	auto it = names.find(machine);
	return it != names.end() ? it->second : "unknown";
}

std::string section_type_name(uint32_t type) {
	static const std::unordered_map<uint32_t, std::string> names = {
		{0, "NULL"}, {1, "PROGBITS"}, {2, "SYMTAB"}, {3, "STRTAB"}, {4, "RELA"},
		{5, "HASH"}, {6, "DYNAMIC"}, {7, "NOTE"}, {8, "NOBITS"}, {9, "REL"},
		{11, "DYNSYM"},
	};
	auto it = names.find(type);
	return it != names.end() ? it->second : "OTHER";
}
