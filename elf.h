#pragma once

#include <cstdint>
#include <stdexcept>
#include <string>
#include <vector>

// Supports both ELF32 and ELF64, little-endian and big-endian.
// Parses fields by explicit byte offset rather than overlaying a struct
// pointer on the raw buffer -- casting an Elf*_Ehdr* over arbitrary bytes
// risks misaligned reads (undefined behavior) and endianness bugs.

constexpr uint8_t ELF_CLASS_32 = 1;
constexpr uint8_t ELF_CLASS_64 = 2;
constexpr uint8_t ELF_DATA_LSB = 1;
constexpr uint8_t ELF_DATA_MSB = 2;

struct ElfHeader {
	uint8_t elf_class = ELF_CLASS_64;
	uint8_t endianness = ELF_DATA_LSB;
	uint8_t version = 1;
	uint8_t osabi = 0;
	uint8_t abiversion = 0;
	uint16_t type = 0;
	uint16_t machine = 0;
	uint32_t flags = 0;
	uint64_t entry = 0;
	uint64_t phoff = 0;
	uint64_t shoff = 0;
	uint16_t ehsize = 0;
	uint16_t phentsize = 0;
	uint16_t phnum = 0;
	uint16_t shentsize = 0;
	uint16_t shnum = 0;
	uint16_t shstrndx = 0;
};

struct SectionHeader {
	std::string name;
	uint32_t type = 0;
	uint64_t flags = 0;
	uint64_t addr = 0;
	uint64_t offset = 0;
	uint64_t size = 0;
	uint32_t link = 0;
	uint32_t info = 0;
	uint64_t addralign = 0;
	uint64_t entsize = 0;
};

struct ProgramHeader {
	uint32_t type = 0;
	uint32_t flags = 0;
	uint64_t offset = 0;
	uint64_t vaddr = 0;
	uint64_t paddr = 0;
	uint64_t filesz = 0;
	uint64_t memsz = 0;
	uint64_t align = 0;
};

struct DynamicEntry {
	int64_t tag = 0;
	uint64_t value = 0;
	std::string tag_name;
	std::string string_value;
};

struct DynamicInfo {
	std::vector<DynamicEntry> entries;
	std::vector<std::string> needed;
	std::string soname;
	std::string rpath;
	std::string runpath;
	bool has_bind_now = false;
	bool has_pie_flag = false;
};

struct SecurityPosture {
	std::string pie;
	std::string pie_detail;
	std::string nx;
	std::string nx_detail;
	std::string relro;
	std::string relro_detail;
	std::string canary;
	std::string canary_detail;
	bool has_interp = false;
	std::string interp;
	bool stripped = false;
};

ElfHeader parse_elf_header(const std::vector<unsigned char> &data);

std::vector<SectionHeader> parse_section_headers(const std::vector<unsigned char> &data, const ElfHeader &header);

std::vector<ProgramHeader> parse_program_headers(const std::vector<unsigned char> &data, const ElfHeader &header);

DynamicInfo parse_dynamic_info(const std::vector<unsigned char> &data,
                               const ElfHeader &header,
                               const std::vector<ProgramHeader> &phdrs,
                               const std::vector<SectionHeader> &shdrs);

SecurityPosture analyze_security(const std::vector<unsigned char> &data,
                                 const ElfHeader &header,
                                 const std::vector<ProgramHeader> &phdrs,
                                 const std::vector<SectionHeader> &shdrs,
                                 const DynamicInfo &dyn);

std::string class_name(uint8_t elf_class);
std::string endian_name(uint8_t endianness);
std::string osabi_name(uint8_t osabi);
std::string type_name(uint16_t type);
std::string machine_name(uint16_t machine);
std::string section_type_name(uint32_t type);
std::string section_flags_str(uint64_t flags);
std::string program_type_name(uint32_t type);
std::string program_flags_str(uint32_t flags);
std::string dynamic_tag_name(int64_t tag);
