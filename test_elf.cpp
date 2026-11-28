// Synthetic unit tests for ELF32/ELF64, little-endian/big-endian parsing,
// program headers, dynamic entries, security posture, and bounds checking.
#include <cassert>
#include <cstring>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

#include "elf.h"

namespace {

void put_u16(std::vector<unsigned char> &buf, size_t offset, uint16_t value, bool big_endian = false) {
	if (buf.size() < offset + 2) buf.resize(offset + 2, 0);
	if (big_endian) {
		buf[offset + 0] = static_cast<unsigned char>((value >> 8) & 0xff);
		buf[offset + 1] = static_cast<unsigned char>(value & 0xff);
	} else {
		buf[offset + 0] = static_cast<unsigned char>(value & 0xff);
		buf[offset + 1] = static_cast<unsigned char>((value >> 8) & 0xff);
	}
}

void put_u32(std::vector<unsigned char> &buf, size_t offset, uint32_t value, bool big_endian = false) {
	if (buf.size() < offset + 4) buf.resize(offset + 4, 0);
	if (big_endian) {
		buf[offset + 0] = static_cast<unsigned char>((value >> 24) & 0xff);
		buf[offset + 1] = static_cast<unsigned char>((value >> 16) & 0xff);
		buf[offset + 2] = static_cast<unsigned char>((value >> 8) & 0xff);
		buf[offset + 3] = static_cast<unsigned char>(value & 0xff);
	} else {
		buf[offset + 0] = static_cast<unsigned char>(value & 0xff);
		buf[offset + 1] = static_cast<unsigned char>((value >> 8) & 0xff);
		buf[offset + 2] = static_cast<unsigned char>((value >> 16) & 0xff);
		buf[offset + 3] = static_cast<unsigned char>((value >> 24) & 0xff);
	}
}

void put_u64(std::vector<unsigned char> &buf, size_t offset, uint64_t value, bool big_endian = false) {
	if (buf.size() < offset + 8) buf.resize(offset + 8, 0);
	if (big_endian) {
		for (size_t i = 0; i < 8; ++i) {
			buf[offset + i] = static_cast<unsigned char>((value >> ((7 - i) * 8)) & 0xff);
		}
	} else {
		for (size_t i = 0; i < 8; ++i) {
			buf[offset + i] = static_cast<unsigned char>((value >> (i * 8)) & 0xff);
		}
	}
}

void put_word(std::vector<unsigned char> &buf, size_t offset, uint64_t value, bool is64, bool big_endian) {
	if (is64) put_u64(buf, offset, value, big_endian);
	else put_u32(buf, offset, static_cast<uint32_t>(value), big_endian);
}

void write_bytes(std::vector<unsigned char> &buf, size_t offset, const std::vector<unsigned char> &bytes) {
	if (buf.size() < offset + bytes.size()) buf.resize(offset + bytes.size(), 0);
	std::memcpy(buf.data() + offset, bytes.data(), bytes.size());
}

void write_cstr(std::vector<unsigned char> &buf, size_t offset, const std::string &s) {
	if (buf.size() < offset + s.size() + 1) buf.resize(offset + s.size() + 1, 0);
	std::memcpy(buf.data() + offset, s.data(), s.size());
	buf[offset + s.size()] = 0;
}

template <typename Fn>
void expect_throw(Fn fn) {
	bool threw = false;
	try {
		fn();
	} catch (const std::runtime_error &) {
		threw = true;
	}
	assert(threw);
}

std::vector<unsigned char> build_minimal_elf64_le() {
	std::vector<unsigned char> buf(64, 0);
	buf[0] = 0x7f; buf[1] = 'E'; buf[2] = 'L'; buf[3] = 'F';
	buf[4] = 2;  // ELFCLASS64
	buf[5] = 1;  // ELFDATA2LSB

	put_u16(buf, 16, 2);          // e_type = EXEC
	put_u16(buf, 18, 0x3e);       // e_machine = x86-64
	put_u64(buf, 24, 0x400000);   // e_entry
	put_u64(buf, 32, 0);          // e_phoff
	put_u64(buf, 40, 64);         // e_shoff
	put_u16(buf, 56, 0);          // e_phnum
	put_u16(buf, 60, 2);          // e_shnum
	put_u16(buf, 62, 1);          // e_shstrndx

	buf.resize(64 + 128, 0);
	size_t sec1 = 64 + 64;
	put_u32(buf, sec1 + 0, 1);     // sh_name
	put_u32(buf, sec1 + 4, 3);     // SHT_STRTAB
	put_u64(buf, sec1 + 24, 192);  // sh_offset
	put_u64(buf, sec1 + 32, 11);   // sh_size

	std::vector<unsigned char> strtab = {0, '.', 's', 'h', 's', 't', 'r', 't', 'a', 'b', 0};
	buf.insert(buf.end(), strtab.begin(), strtab.end());
	return buf;
}

std::vector<unsigned char> build_elf32(bool big_endian, uint16_t machine, uint64_t entry) {
	std::vector<unsigned char> buf(52, 0);
	buf[0] = 0x7f; buf[1] = 'E'; buf[2] = 'L'; buf[3] = 'F';
	buf[4] = 1;  // ELFCLASS32
	buf[5] = big_endian ? 2 : 1;
	buf[6] = 1;  // EV_CURRENT

	// Layout:
	// [0..52)    ELF32 header
	// [52..116)  2 Program Headers (2 * 32 = 64)
	// [116..132) .shstrtab ("\0.shstrtab\0.text\0")
	// [132..140) .text (8 bytes)
	// [140..260) 3 Section Headers (3 * 40 = 120)
	const uint32_t phoff = 52;
	const uint32_t shstr_off = 116;
	const std::vector<unsigned char> shstr = {
		0, '.', 's', 'h', 's', 't', 'r', 't', 'a', 'b', 0, '.', 't', 'e', 'x', 't', 0
	};
	const uint32_t text_off = shstr_off + static_cast<uint32_t>(shstr.size());
	const uint32_t shoff = text_off + 8;

	put_u16(buf, 16, 2, big_endian);                             // e_type = EXEC
	put_u16(buf, 18, machine, big_endian);                       // e_machine
	put_u32(buf, 20, 1, big_endian);                             // e_version
	put_u32(buf, 24, static_cast<uint32_t>(entry), big_endian);  // e_entry
	put_u32(buf, 28, phoff, big_endian);                         // e_phoff
	put_u32(buf, 32, shoff, big_endian);                         // e_shoff
	put_u16(buf, 40, 52, big_endian);                            // e_ehsize
	put_u16(buf, 42, 32, big_endian);                            // e_phentsize
	put_u16(buf, 44, 2, big_endian);                             // e_phnum
	put_u16(buf, 46, 40, big_endian);                            // e_shentsize
	put_u16(buf, 48, 3, big_endian);                             // e_shnum
	put_u16(buf, 50, 1, big_endian);                             // e_shstrndx

	buf.resize(shoff + 3 * 40, 0);

	// Phdr 0: PT_LOAD
	put_u32(buf, phoff + 0, 1, big_endian);           // p_type = PT_LOAD
	put_u32(buf, phoff + 4, 0, big_endian);           // p_offset
	put_u32(buf, phoff + 8, 0x08048000, big_endian);  // p_vaddr
	put_u32(buf, phoff + 12, 0x08048000, big_endian); // p_paddr
	put_u32(buf, phoff + 16, shoff, big_endian);      // p_filesz
	put_u32(buf, phoff + 20, shoff, big_endian);      // p_memsz
	put_u32(buf, phoff + 24, 5, big_endian);          // p_flags = R|X
	put_u32(buf, phoff + 28, 0x1000, big_endian);     // p_align

	// Phdr 1: PT_GNU_STACK (RWE -> NX disabled)
	size_t ph1 = phoff + 32;
	put_u32(buf, ph1 + 0, 0x6474e551u, big_endian);   // PT_GNU_STACK
	put_u32(buf, ph1 + 24, 7, big_endian);            // p_flags = R|W|X

	write_bytes(buf, shstr_off, shstr);

	// Shdr 1: .shstrtab
	size_t sh1 = shoff + 40;
	put_u32(buf, sh1 + 0, 1, big_endian);
	put_u32(buf, sh1 + 4, 3, big_endian);  // STRTAB
	put_u32(buf, sh1 + 16, shstr_off, big_endian);
	put_u32(buf, sh1 + 20, static_cast<uint32_t>(shstr.size()), big_endian);

	// Shdr 2: .text
	size_t sh2 = shoff + 80;
	put_u32(buf, sh2 + 0, 11, big_endian);  // ".text"
	put_u32(buf, sh2 + 4, 1, big_endian);   // PROGBITS
	put_u32(buf, sh2 + 8, 6, big_endian);   // SHF_ALLOC | SHF_EXECINSTR
	put_u32(buf, sh2 + 12, static_cast<uint32_t>(entry), big_endian);
	put_u32(buf, sh2 + 16, text_off, big_endian);
	put_u32(buf, sh2 + 20, 8, big_endian);

	return buf;
}

struct FullElfOptions {
	bool is64 = true;
	bool big_endian = false;
	uint16_t type = 3;      // ET_DYN
	uint16_t machine = 0x3e;
	bool has_interp = true;
	bool gnu_stack_exec = false;
	bool has_gnu_stack = true;
	bool has_relro = true;
	bool bind_now = true;
	bool pie_flag = true;
	bool has_canary = true;
	bool include_shdrs = true;
	bool include_symtab = true;
};

std::vector<unsigned char> build_rich_elf(const FullElfOptions &opt) {
	const bool is64 = opt.is64;
	const bool be = opt.big_endian;
	const size_t ehdr_sz = is64 ? 64 : 52;
	const size_t phdr_sz = is64 ? 56 : 32;
	const size_t shdr_sz = is64 ? 64 : 40;
	const size_t dyn_sz = is64 ? 16 : 8;
	const size_t sym_sz = is64 ? 24 : 16;

	std::vector<unsigned char> buf(ehdr_sz, 0);
	buf[0] = 0x7f; buf[1] = 'E'; buf[2] = 'L'; buf[3] = 'F';
	buf[4] = is64 ? 2 : 1;
	buf[5] = be ? 2 : 1;
	buf[6] = 1;

	// Build program headers list
	std::vector<uint32_t> ph_types;
	ph_types.push_back(1);  // PT_LOAD
	if (opt.has_interp) ph_types.push_back(3);  // PT_INTERP
	ph_types.push_back(2);  // PT_DYNAMIC
	if (opt.has_gnu_stack) ph_types.push_back(0x6474e551u);
	if (opt.has_relro) ph_types.push_back(0x6474e552u);

	const size_t phoff = ehdr_sz;
	const size_t data_start = phoff + ph_types.size() * phdr_sz;
	buf.resize(data_start, 0);

	size_t cursor = data_start;

	// 1. .interp
	const size_t interp_off = cursor;
	const std::string interp_str = "/lib64/ld-linux-x86-64.so.2";
	write_cstr(buf, interp_off, interp_str);
	const size_t interp_sz = interp_str.size() + 1;
	cursor = buf.size();

	// 2. .dynstr: "\0libc.so.6\0libm.so.6\0libdemo.so\0/opt/lib\0__stack_chk_fail\0main\0"
	const size_t dynstr_off = cursor;
	std::vector<unsigned char> dynstr = {0};
	auto add_str = [&](const std::string &s) -> uint32_t {
		uint32_t off = static_cast<uint32_t>(dynstr.size());
		dynstr.insert(dynstr.end(), s.begin(), s.end());
		dynstr.push_back(0);
		return off;
	};
	uint32_t off_libc = add_str("libc.so.6");
	uint32_t off_libm = add_str("libm.so.6");
	uint32_t off_soname = add_str("libdemo.so");
	uint32_t off_runpath = add_str("/opt/lib");
	uint32_t off_canary = add_str(opt.has_canary ? "__stack_chk_fail" : "puts");
	uint32_t off_main = add_str("main");
	write_bytes(buf, dynstr_off, dynstr);
	const size_t dynstr_sz = dynstr.size();
	cursor = buf.size();

	// 3. .dynsym (2 symbols: NULL + target symbol)
	const size_t dynsym_off = cursor;
	buf.resize(dynsym_off + 2 * sym_sz, 0);
	put_u32(buf, dynsym_off + sym_sz, off_canary, be);
	const size_t dynsym_sz = 2 * sym_sz;
	cursor = buf.size();

	// 4. .symtab (if included)
	const size_t symtab_off = cursor;
	if (opt.include_symtab) {
		buf.resize(symtab_off + 2 * sym_sz, 0);
		put_u32(buf, symtab_off + sym_sz, off_main, be);
		cursor = buf.size();
	}
	const size_t symtab_sz = opt.include_symtab ? 2 * sym_sz : 0;

	// 5. .dynamic
	const size_t dyn_off = cursor;
	struct DynPair { int64_t tag; uint64_t val; };
	std::vector<DynPair> dyn_entries = {
		{1, off_libc},                      // DT_NEEDED
		{1, off_libm},                      // DT_NEEDED
		{14, off_soname},                   // DT_SONAME
		{29, off_runpath},                  // DT_RUNPATH
		{5, 0x100000 + dynstr_off},         // DT_STRTAB (vaddr)
		{10, dynstr_sz},                    // DT_STRSZ
	};
	if (opt.bind_now) {
		dyn_entries.push_back({24, 0});     // DT_BIND_NOW
		dyn_entries.push_back({30, 0x8});   // DT_FLAGS = DF_BIND_NOW
	}
	uint64_t flags1 = (opt.bind_now ? 0x1ULL : 0ULL) | (opt.pie_flag ? 0x08000000ULL : 0ULL);
	if (flags1 != 0) {
		dyn_entries.push_back({0x6ffffffb, flags1});  // DT_FLAGS_1
	}
	dyn_entries.push_back({0, 0});          // DT_NULL

	buf.resize(dyn_off + dyn_entries.size() * dyn_sz, 0);
	for (size_t i = 0; i < dyn_entries.size(); ++i) {
		size_t eo = dyn_off + i * dyn_sz;
		put_word(buf, eo, static_cast<uint64_t>(dyn_entries[i].tag), is64, be);
		put_word(buf, eo + (is64 ? 8 : 4), dyn_entries[i].val, is64, be);
	}
	const size_t dyn_total_sz = dyn_entries.size() * dyn_sz;
	cursor = buf.size();

	// 6. .shstrtab
	const size_t shstr_off = cursor;
	std::vector<unsigned char> shstr = {0};
	auto add_shstr = [&](const std::string &s) -> uint32_t {
		uint32_t off = static_cast<uint32_t>(shstr.size());
		shstr.insert(shstr.end(), s.begin(), s.end());
		shstr.push_back(0);
		return off;
	};
	uint32_t sh_name_shstr = add_shstr(".shstrtab");
	uint32_t sh_name_dynstr = add_shstr(".dynstr");
	uint32_t sh_name_dynsym = add_shstr(".dynsym");
	uint32_t sh_name_dyn = add_shstr(".dynamic");
	uint32_t sh_name_symtab = add_shstr(".symtab");
	write_bytes(buf, shstr_off, shstr);
	const size_t shstr_sz = shstr.size();
	cursor = buf.size();

	const size_t load_end = cursor;

	// Write program headers
	for (size_t i = 0; i < ph_types.size(); ++i) {
		size_t po = phoff + i * phdr_sz;
		uint32_t pt = ph_types[i];
		uint32_t pflags = 4;  // PF_R
		uint64_t p_off = 0, p_vaddr = 0x100000, p_filesz = load_end, p_memsz = load_end, p_align = 0x1000;
		if (pt == 1) {  // PT_LOAD
			pflags = 5;  // R|X
		} else if (pt == 3) {  // PT_INTERP
			p_off = interp_off; p_vaddr = 0x100000 + interp_off; p_filesz = interp_sz; p_memsz = interp_sz; p_align = 1;
		} else if (pt == 2) {  // PT_DYNAMIC
			pflags = 6;  // R|W
			p_off = dyn_off; p_vaddr = 0x100000 + dyn_off; p_filesz = dyn_total_sz; p_memsz = dyn_total_sz; p_align = 8;
		} else if (pt == 0x6474e551u) {  // PT_GNU_STACK
			pflags = opt.gnu_stack_exec ? 7u : 6u;
			p_off = 0; p_vaddr = 0; p_filesz = 0; p_memsz = 0; p_align = 16;
		} else if (pt == 0x6474e552u) {  // PT_GNU_RELRO
			pflags = 4;
			p_off = dyn_off; p_vaddr = 0x100000 + dyn_off; p_filesz = dyn_total_sz; p_memsz = dyn_total_sz; p_align = 1;
		}

		put_u32(buf, po + 0, pt, be);
		if (is64) {
			put_u32(buf, po + 4, pflags, be);
			put_u64(buf, po + 8, p_off, be);
			put_u64(buf, po + 16, p_vaddr, be);
			put_u64(buf, po + 24, p_vaddr, be);
			put_u64(buf, po + 32, p_filesz, be);
			put_u64(buf, po + 40, p_memsz, be);
			put_u64(buf, po + 48, p_align, be);
		} else {
			put_u32(buf, po + 4, static_cast<uint32_t>(p_off), be);
			put_u32(buf, po + 8, static_cast<uint32_t>(p_vaddr), be);
			put_u32(buf, po + 12, static_cast<uint32_t>(p_vaddr), be);
			put_u32(buf, po + 16, static_cast<uint32_t>(p_filesz), be);
			put_u32(buf, po + 20, static_cast<uint32_t>(p_memsz), be);
			put_u32(buf, po + 24, pflags, be);
			put_u32(buf, po + 28, static_cast<uint32_t>(p_align), be);
		}
	}

	uint64_t shoff = 0;
	uint16_t shnum = 0;
	uint16_t shstrndx = 0;

	if (opt.include_shdrs) {
		shoff = cursor;
		struct SecDef {
			uint32_t name; uint32_t type; uint64_t flags; uint64_t addr; uint64_t off; uint64_t sz; uint32_t link; uint64_t entsize;
		};
		std::vector<SecDef> secs;
		secs.push_back({0, 0, 0, 0, 0, 0, 0, 0});  // 0: NULL
		secs.push_back({sh_name_shstr, 3, 0, 0, shstr_off, shstr_sz, 0, 0});       // 1: .shstrtab
		secs.push_back({sh_name_dynstr, 3, 2, 0x100000 + dynstr_off, dynstr_off, dynstr_sz, 0, 0});  // 2: .dynstr
		secs.push_back({sh_name_dynsym, 11, 2, 0x100000 + dynsym_off, dynsym_off, dynsym_sz, 2, sym_sz});  // 3: .dynsym -> .dynstr(2)
		secs.push_back({sh_name_dyn, 6, 3, 0x100000 + dyn_off, dyn_off, dyn_total_sz, 2, dyn_sz});  // 4: .dynamic -> .dynstr(2)
		if (opt.include_symtab) {
			secs.push_back({sh_name_symtab, 2, 0, 0, symtab_off, symtab_sz, 2, sym_sz});  // 5: .symtab -> .dynstr(2)
		}

		shnum = static_cast<uint16_t>(secs.size());
		shstrndx = 1;
		buf.resize(shoff + shnum * shdr_sz, 0);
		for (size_t i = 0; i < secs.size(); ++i) {
			size_t so = shoff + i * shdr_sz;
			put_u32(buf, so + 0, secs[i].name, be);
			put_u32(buf, so + 4, secs[i].type, be);
			if (is64) {
				put_u64(buf, so + 8, secs[i].flags, be);
				put_u64(buf, so + 16, secs[i].addr, be);
				put_u64(buf, so + 24, secs[i].off, be);
				put_u64(buf, so + 32, secs[i].sz, be);
				put_u32(buf, so + 40, secs[i].link, be);
				put_u64(buf, so + 56, secs[i].entsize, be);
			} else {
				put_u32(buf, so + 8, static_cast<uint32_t>(secs[i].flags), be);
				put_u32(buf, so + 12, static_cast<uint32_t>(secs[i].addr), be);
				put_u32(buf, so + 16, static_cast<uint32_t>(secs[i].off), be);
				put_u32(buf, so + 20, static_cast<uint32_t>(secs[i].sz), be);
				put_u32(buf, so + 24, secs[i].link, be);
				put_u32(buf, so + 36, static_cast<uint32_t>(secs[i].entsize), be);
			}
		}
	}

	// Write ELF header fields
	put_u16(buf, 16, opt.type, be);
	put_u16(buf, 18, opt.machine, be);
	put_u32(buf, 20, 1, be);
	if (is64) {
		put_u64(buf, 24, 0x101000, be);
		put_u64(buf, 32, phoff, be);
		put_u64(buf, 40, shoff, be);
		put_u16(buf, 52, static_cast<uint16_t>(ehdr_sz), be);
		put_u16(buf, 54, static_cast<uint16_t>(phdr_sz), be);
		put_u16(buf, 56, static_cast<uint16_t>(ph_types.size()), be);
		put_u16(buf, 58, static_cast<uint16_t>(shdr_sz), be);
		put_u16(buf, 60, shnum, be);
		put_u16(buf, 62, shstrndx, be);
	} else {
		put_u32(buf, 24, 0x101000, be);
		put_u32(buf, 28, static_cast<uint32_t>(phoff), be);
		put_u32(buf, 32, static_cast<uint32_t>(shoff), be);
		put_u16(buf, 40, static_cast<uint16_t>(ehdr_sz), be);
		put_u16(buf, 42, static_cast<uint16_t>(phdr_sz), be);
		put_u16(buf, 44, static_cast<uint16_t>(ph_types.size()), be);
		put_u16(buf, 46, static_cast<uint16_t>(shdr_sz), be);
		put_u16(buf, 48, shnum, be);
		put_u16(buf, 50, shstrndx, be);
	}

	return buf;
}

}  // namespace

static void test_parses_elf64_le_minimal() {
	auto data = build_minimal_elf64_le();
	ElfHeader header = parse_elf_header(data);
	assert(header.elf_class == ELF_CLASS_64);
	assert(header.endianness == ELF_DATA_LSB);
	assert(header.type == 2);
	assert(header.machine == 0x3e);
	assert(header.entry == 0x400000);
	assert(header.shnum == 2);
	assert(header.shstrndx == 1);
	assert(type_name(header.type) == "EXEC");
	assert(machine_name(header.machine) == "x86-64");

	auto sections = parse_section_headers(data, header);
	assert(sections.size() == 2);
	assert(sections[0].name.empty());
	assert(sections[1].name == ".shstrtab");
	assert(section_type_name(sections[1].type) == "STRTAB");
}

static void test_parses_elf32_le_and_be() {
	// ELF32 little-endian (ARM)
	auto le32 = build_elf32(false, 0x28, 0x08048100);
	ElfHeader h_le = parse_elf_header(le32);
	assert(h_le.elf_class == ELF_CLASS_32);
	assert(h_le.endianness == ELF_DATA_LSB);
	assert(h_le.machine == 0x28);
	assert(h_le.entry == 0x08048100);
	assert(machine_name(h_le.machine) == "ARM");
	auto secs_le = parse_section_headers(le32, h_le);
	assert(secs_le.size() == 3);
	assert(secs_le[1].name == ".shstrtab");
	assert(secs_le[2].name == ".text");
	assert(section_flags_str(secs_le[2].flags) == "AX");
	auto phs_le = parse_program_headers(le32, h_le);
	assert(phs_le.size() == 2);
	assert(program_type_name(phs_le[0].type) == "LOAD");
	assert(program_flags_str(phs_le[0].flags) == "R-X");
	assert(program_type_name(phs_le[1].type) == "GNU_STACK");
	assert(program_flags_str(phs_le[1].flags) == "RWX");

	// ELF32 big-endian (MIPS)
	auto be32 = build_elf32(true, 0x08, 0x00400080);
	ElfHeader h_be = parse_elf_header(be32);
	assert(h_be.elf_class == ELF_CLASS_32);
	assert(h_be.endianness == ELF_DATA_MSB);
	assert(class_name(h_be.elf_class) == "ELF32");
	assert(endian_name(h_be.endianness) == "big-endian");
	assert(machine_name(h_be.machine) == "MIPS");
	assert(h_be.entry == 0x00400080);
	auto secs_be = parse_section_headers(be32, h_be);
	assert(secs_be.size() == 3);
	assert(secs_be[2].name == ".text");
	auto phs_be = parse_program_headers(be32, h_be);
	assert(phs_be.size() == 2);
	assert(phs_be[0].vaddr == 0x08048000);
}

static void test_parses_elf64_be_segments_dynamic_and_security() {
	FullElfOptions opt;
	opt.is64 = true;
	opt.big_endian = true;
	opt.machine = 0x15;  // PowerPC64
	opt.type = 3;        // ET_DYN
	opt.has_interp = true;
	opt.gnu_stack_exec = false;
	opt.has_gnu_stack = true;
	opt.has_relro = true;
	opt.bind_now = true;
	opt.pie_flag = true;
	opt.has_canary = true;

	auto data = build_rich_elf(opt);
	ElfHeader h = parse_elf_header(data);
	assert(h.elf_class == ELF_CLASS_64);
	assert(h.endianness == ELF_DATA_MSB);
	assert(machine_name(h.machine) == "PowerPC64");

	auto sh = parse_section_headers(data, h);
	auto ph = parse_program_headers(data, h);
	auto dyn = parse_dynamic_info(data, h, ph, sh);
	auto sec = analyze_security(data, h, ph, sh, dyn);

	assert(dyn.needed.size() == 2);
	assert(dyn.needed[0] == "libc.so.6");
	assert(dyn.needed[1] == "libm.so.6");
	assert(dyn.soname == "libdemo.so");
	assert(dyn.runpath == "/opt/lib");
	assert(dyn.has_bind_now);
	assert(dyn.has_pie_flag);

	assert(sec.pie == "Enabled");
	assert(sec.nx == "Enabled");
	assert(sec.relro == "Full");
	assert(sec.canary == "Enabled");
	assert(sec.has_interp);
	assert(sec.interp == "/lib64/ld-linux-x86-64.so.2");
	assert(!sec.stripped);
}

static void test_dynamic_fallback_without_section_headers() {
	FullElfOptions opt;
	opt.is64 = false;  // Also exercise ELF32 dynamic + security!
	opt.big_endian = false;
	opt.machine = 0x03;
	opt.include_shdrs = false;
	opt.include_symtab = false;
	opt.has_canary = false;
	opt.bind_now = false;

	auto data = build_rich_elf(opt);
	ElfHeader h = parse_elf_header(data);
	auto sh = parse_section_headers(data, h);
	assert(sh.empty());
	auto ph = parse_program_headers(data, h);
	auto dyn = parse_dynamic_info(data, h, ph, sh);
	auto sec = analyze_security(data, h, ph, sh, dyn);

	assert(dyn.needed.size() == 2);
	assert(dyn.needed[0] == "libc.so.6");
	assert(dyn.needed[1] == "libm.so.6");
	assert(sec.pie == "Enabled");
	assert(sec.nx == "Enabled");
	assert(sec.relro == "Partial");
	assert(sec.canary == "Unknown");
	assert(sec.stripped);
}

static void test_security_disabled_and_dso_variants() {
	// Weak ET_EXEC binary: no PIE, exec stack, no RELRO, symtab without __stack_chk_fail
	FullElfOptions weak;
	weak.is64 = true;
	weak.big_endian = false;
	weak.type = 2;  // ET_EXEC
	weak.has_interp = false;
	weak.has_gnu_stack = true;
	weak.gnu_stack_exec = true;
	weak.has_relro = false;
	weak.bind_now = false;
	weak.pie_flag = false;
	weak.has_canary = false;

	auto d1 = build_rich_elf(weak);
	auto h1 = parse_elf_header(d1);
	auto sh1 = parse_section_headers(d1, h1);
	auto ph1 = parse_program_headers(d1, h1);
	auto dyn1 = parse_dynamic_info(d1, h1, ph1, sh1);
	auto sec1 = analyze_security(d1, h1, ph1, sh1, dyn1);
	assert(sec1.pie == "Disabled");
	assert(sec1.nx == "Disabled");
	assert(sec1.relro == "None");
	assert(sec1.canary == "Disabled");

	// Shared library (ET_DYN without PT_INTERP and without DF_1_PIE), no PT_GNU_STACK
	FullElfOptions dso = weak;
	dso.type = 3;
	dso.has_gnu_stack = false;
	auto d2 = build_rich_elf(dso);
	auto h2 = parse_elf_header(d2);
	auto sh2 = parse_section_headers(d2, h2);
	auto ph2 = parse_program_headers(d2, h2);
	auto dyn2 = parse_dynamic_info(d2, h2, ph2, sh2);
	auto sec2 = analyze_security(d2, h2, ph2, sh2, dyn2);
	assert(sec2.pie == "DSO");
	assert(sec2.nx == "Unknown");
}

static void test_rejects_malformed_and_truncated_buffers() {
	// Empty & tiny buffers
	expect_throw([] { parse_elf_header({}); });
	expect_throw([] { parse_elf_header({0x7f, 'E', 'L', 'F'}); });

	// Bad magic
	std::vector<unsigned char> bad_magic(64, 0);
	bad_magic[0] = 'X';
	expect_throw([&] { parse_elf_header(bad_magic); });

	// Invalid ELF class & endianness
	auto bad_class = build_minimal_elf64_le();
	bad_class[4] = 3;
	expect_throw([&] { parse_elf_header(bad_class); });

	auto bad_endian = build_minimal_elf64_le();
	bad_endian[5] = 0;
	expect_throw([&] { parse_elf_header(bad_endian); });

	// Truncated ELF32 / ELF64 headers
	auto trunc64 = build_minimal_elf64_le();
	trunc64.resize(63);
	expect_throw([&] { parse_elf_header(trunc64); });

	auto trunc32 = build_elf32(false, 0x03, 0x1000);
	trunc32.resize(51);
	expect_throw([&] { parse_elf_header(trunc32); });

	// Out-of-bounds shoff / shnum overflow
	auto bad_shoff = build_minimal_elf64_le();
	put_u64(bad_shoff, 40, 0xdeadbeefULL);
	auto h_bad_shoff = parse_elf_header(bad_shoff);
	expect_throw([&] { parse_section_headers(bad_shoff, h_bad_shoff); });

	auto bad_shnum = build_minimal_elf64_le();
	put_u16(bad_shnum, 60, 0xffff);
	auto h_bad_shnum = parse_elf_header(bad_shnum);
	expect_throw([&] { parse_section_headers(bad_shnum, h_bad_shnum); });

	// Invalid shentsize
	auto bad_shent = build_minimal_elf64_le();
	put_u16(bad_shent, 58, 16);
	auto h_bad_shent = parse_elf_header(bad_shent);
	expect_throw([&] { parse_section_headers(bad_shent, h_bad_shent); });

	// Out-of-range shstrndx
	auto bad_shstrndx = build_minimal_elf64_le();
	put_u16(bad_shstrndx, 62, 99);
	auto h_bad_shstrndx = parse_elf_header(bad_shstrndx);
	expect_throw([&] { parse_section_headers(bad_shstrndx, h_bad_shstrndx); });

	// Truncated .shstrtab payload
	auto trunc_strtab = build_minimal_elf64_le();
	trunc_strtab.pop_back();
	auto h_trunc_strtab = parse_elf_header(trunc_strtab);
	expect_throw([&] { parse_section_headers(trunc_strtab, h_trunc_strtab); });

	// Truncated program headers & invalid phentsize
	auto bad_phoff = build_elf32(false, 0x03, 0x1000);
	put_u32(bad_phoff, 28, 99999);
	auto h_bad_phoff = parse_elf_header(bad_phoff);
	expect_throw([&] { parse_program_headers(bad_phoff, h_bad_phoff); });

	auto bad_phent = build_elf32(false, 0x03, 0x1000);
	put_u16(bad_phent, 42, 8);
	auto h_bad_phent = parse_elf_header(bad_phent);
	expect_throw([&] { parse_program_headers(bad_phent, h_bad_phent); });

	// Out-of-bounds dynamic table
	auto rich = build_rich_elf({});
	auto h_rich = parse_elf_header(rich);
	auto sh_rich = parse_section_headers(rich, h_rich);
	auto ph_rich = parse_program_headers(rich, h_rich);
	sh_rich[4].size = 0xffffff;  // corrupt SHT_DYNAMIC size
	expect_throw([&] { parse_dynamic_info(rich, h_rich, ph_rich, sh_rich); });
}

int main() {
	test_parses_elf64_le_minimal();
	test_parses_elf32_le_and_be();
	test_parses_elf64_be_segments_dynamic_and_security();
	test_dynamic_fallback_without_section_headers();
	test_security_disabled_and_dso_variants();
	test_rejects_malformed_and_truncated_buffers();
	std::cout << "ok" << std::endl;
	return 0;
}
