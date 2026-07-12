// Builds a minimal, real, byte-exact ELF64 file in memory (header + a
// NULL section + a .shstrtab section) rather than depending on a real
// binary being present on the test machine.
#include <cassert>
#include <cstring>
#include <iostream>
#include <stdexcept>
#include <vector>

#include "elf.h"

namespace {

void put_u16(std::vector<unsigned char> &buf, size_t offset, uint16_t value) {
	if (buf.size() < offset + 2) buf.resize(offset + 2, 0);
	std::memcpy(buf.data() + offset, &value, 2);
}
void put_u32(std::vector<unsigned char> &buf, size_t offset, uint32_t value) {
	if (buf.size() < offset + 4) buf.resize(offset + 4, 0);
	std::memcpy(buf.data() + offset, &value, 4);
}
void put_u64(std::vector<unsigned char> &buf, size_t offset, uint64_t value) {
	if (buf.size() < offset + 8) buf.resize(offset + 8, 0);
	std::memcpy(buf.data() + offset, &value, 8);
}

std::vector<unsigned char> build_minimal_elf() {
	std::vector<unsigned char> buf(64, 0);  // ELF header

	buf[0] = 0x7f; buf[1] = 'E'; buf[2] = 'L'; buf[3] = 'F';
	buf[4] = 2;  // ELFCLASS64
	buf[5] = 1;  // ELFDATA2LSB (little-endian)

	put_u16(buf, 16, 2);          // e_type = EXEC
	put_u16(buf, 18, 0x3e);       // e_machine = x86-64
	put_u64(buf, 24, 0x400000);   // e_entry
	put_u64(buf, 32, 0);          // e_phoff
	put_u64(buf, 40, 64);         // e_shoff -- right after the 64-byte header
	put_u16(buf, 56, 0);          // e_phnum
	put_u16(buf, 60, 2);          // e_shnum: NULL section + .shstrtab
	put_u16(buf, 62, 1);          // e_shstrndx: section 1 holds the names

	// section header table: 2 entries * 64 bytes, starting at offset 64
	buf.resize(64 + 128, 0);

	// section 0: NULL section, all-zero (already zeroed by resize)

	// section 1: .shstrtab
	size_t sec1 = 64 + 64;
	put_u32(buf, sec1 + 0, 1);     // sh_name: offset 1 into the strtab bytes below
	put_u32(buf, sec1 + 4, 3);     // sh_type = STRTAB
	put_u64(buf, sec1 + 24, 192);  // sh_offset: strtab bytes start right after headers
	put_u64(buf, sec1 + 32, 11);   // sh_size

	// strtab contents at offset 192: "\0.shstrtab\0"
	std::vector<unsigned char> strtab = {0, '.', 's', 'h', 's', 't', 'r', 't', 'a', 'b', 0};
	buf.insert(buf.end(), strtab.begin(), strtab.end());

	return buf;
}

}  // namespace

static void test_parses_header_fields() {
	auto data = build_minimal_elf();
	ElfHeader header = parse_elf_header(data);
	assert(header.type == 2);
	assert(header.machine == 0x3e);
	assert(header.entry == 0x400000);
	assert(header.shnum == 2);
	assert(header.shstrndx == 1);
	assert(type_name(header.type) == "EXEC");
	assert(machine_name(header.machine) == "x86-64");
}

static void test_parses_section_names_via_shstrtab() {
	auto data = build_minimal_elf();
	ElfHeader header = parse_elf_header(data);
	auto sections = parse_section_headers(data, header);
	assert(sections.size() == 2);
	assert(sections[0].name.empty());  // NULL section: name index 0 is always the empty string
	assert(sections[1].name == ".shstrtab");
	assert(section_type_name(sections[1].type) == "STRTAB");
}

static void test_rejects_bad_magic() {
	std::vector<unsigned char> bad(64, 0);
	bad[0] = 'X';
	bool threw = false;
	try {
		parse_elf_header(bad);
	} catch (const std::runtime_error &) {
		threw = true;
	}
	assert(threw);
}

static void test_rejects_truncated_file() {
	std::vector<unsigned char> tiny = {0x7f, 'E', 'L', 'F'};
	bool threw = false;
	try {
		parse_elf_header(tiny);
	} catch (const std::runtime_error &) {
		threw = true;
	}
	assert(threw);
}

static void test_rejects_32bit_and_big_endian() {
	auto data32 = build_minimal_elf();
	data32[4] = 1;  // ELFCLASS32
	bool threw32 = false;
	try { parse_elf_header(data32); } catch (const std::runtime_error &) { threw32 = true; }
	assert(threw32);

	auto data_be = build_minimal_elf();
	data_be[5] = 2;  // ELFDATA2MSB
	bool threw_be = false;
	try { parse_elf_header(data_be); } catch (const std::runtime_error &) { threw_be = true; }
	assert(threw_be);
}

int main() {
	test_parses_header_fields();
	test_parses_section_names_via_shstrtab();
	test_rejects_bad_magic();
	test_rejects_truncated_file();
	test_rejects_32bit_and_big_endian();
	std::cout << "ok" << std::endl;
	return 0;
}
