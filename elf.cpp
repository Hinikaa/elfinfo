#include "elf.h"

#include <algorithm>
#include <cstdio>
#include <unordered_map>

namespace {

constexpr uint32_t SHT_SYMTAB = 2;
constexpr uint32_t SHT_STRTAB = 3;
constexpr uint32_t SHT_DYNAMIC = 6;
constexpr uint32_t SHT_NOBITS = 8;
constexpr uint32_t SHT_DYNSYM = 11;

constexpr uint32_t PT_LOAD = 1;
constexpr uint32_t PT_DYNAMIC = 2;
constexpr uint32_t PT_INTERP = 3;
constexpr uint32_t PT_GNU_STACK = 0x6474e551u;
constexpr uint32_t PT_GNU_RELRO = 0x6474e552u;

constexpr uint32_t PF_X = 0x1;
constexpr uint32_t PF_W = 0x2;
constexpr uint32_t PF_R = 0x4;

constexpr int64_t DT_NULL = 0;
constexpr int64_t DT_NEEDED = 1;
constexpr int64_t DT_STRTAB = 5;
constexpr int64_t DT_STRSZ = 10;
constexpr int64_t DT_SONAME = 14;
constexpr int64_t DT_RPATH = 15;
constexpr int64_t DT_BIND_NOW = 24;
constexpr int64_t DT_RUNPATH = 29;
constexpr int64_t DT_FLAGS = 30;
constexpr int64_t DT_FLAGS_1 = 0x6ffffffb;

constexpr uint64_t DF_BIND_NOW = 0x8;
constexpr uint64_t DF_1_NOW = 0x1;
constexpr uint64_t DF_1_PIE = 0x08000000;

void check_bounds(size_t total, uint64_t offset, uint64_t size, const char *what) {
	if (offset > total || size > total - offset) {
		throw std::runtime_error(std::string("truncated or out-of-bounds ") + what);
	}
}

void check_table_bounds(size_t total, uint64_t offset, uint64_t count, uint64_t entsize, const char *what) {
	if (offset > total || entsize == 0 || count > (total - offset) / entsize) {
		throw std::runtime_error(std::string("truncated or out-of-bounds ") + what);
	}
}

uint16_t read_u16(const std::vector<unsigned char> &data, size_t offset, bool big_endian) {
	if (offset > data.size() || data.size() - offset < 2) {
		throw std::runtime_error("truncated file");
	}
	if (big_endian) {
		return static_cast<uint16_t>((static_cast<uint16_t>(data[offset]) << 8) |
		                             static_cast<uint16_t>(data[offset + 1]));
	}
	return static_cast<uint16_t>(static_cast<uint16_t>(data[offset]) |
	                             (static_cast<uint16_t>(data[offset + 1]) << 8));
}

uint32_t read_u32(const std::vector<unsigned char> &data, size_t offset, bool big_endian) {
	if (offset > data.size() || data.size() - offset < 4) {
		throw std::runtime_error("truncated file");
	}
	if (big_endian) {
		return (static_cast<uint32_t>(data[offset]) << 24) |
		       (static_cast<uint32_t>(data[offset + 1]) << 16) |
		       (static_cast<uint32_t>(data[offset + 2]) << 8) |
		       static_cast<uint32_t>(data[offset + 3]);
	}
	return static_cast<uint32_t>(data[offset]) |
	       (static_cast<uint32_t>(data[offset + 1]) << 8) |
	       (static_cast<uint32_t>(data[offset + 2]) << 16) |
	       (static_cast<uint32_t>(data[offset + 3]) << 24);
}

uint64_t read_u64(const std::vector<unsigned char> &data, size_t offset, bool big_endian) {
	if (offset > data.size() || data.size() - offset < 8) {
		throw std::runtime_error("truncated file");
	}
	uint64_t value = 0;
	if (big_endian) {
		for (size_t i = 0; i < 8; ++i) {
			value = (value << 8) | static_cast<uint64_t>(data[offset + i]);
		}
	} else {
		for (size_t i = 0; i < 8; ++i) {
			value |= static_cast<uint64_t>(data[offset + i]) << (i * 8);
		}
	}
	return value;
}

uint64_t read_word(const std::vector<unsigned char> &data, size_t offset, bool is64, bool big_endian) {
	return is64 ? read_u64(data, offset, big_endian)
	            : static_cast<uint64_t>(read_u32(data, offset, big_endian));
}

std::string read_cstr_bounded(const std::vector<unsigned char> &data,
                              size_t table_offset,
                              size_t table_size,
                              uint64_t str_offset) {
	if (table_offset > data.size()) {
		return {};
	}
	size_t avail = data.size() - table_offset;
	size_t limit = std::min(table_size, avail);
	if (str_offset >= limit) {
		return {};
	}
	size_t start = table_offset + static_cast<size_t>(str_offset);
	size_t end = table_offset + limit;
	constexpr size_t max_len = 4096;
	end = std::min(end, start + max_len);

	std::string out;
	for (size_t pos = start; pos < end && data[pos] != 0; ++pos) {
		out.push_back(static_cast<char>(data[pos]));
	}
	return out;
}

bool vaddr_to_offset(const std::vector<ProgramHeader> &phdrs, uint64_t vaddr, uint64_t &out_offset) {
	for (const auto &ph : phdrs) {
		if (ph.type != PT_LOAD || ph.filesz == 0) {
			continue;
		}
		if (vaddr >= ph.vaddr && (vaddr - ph.vaddr) < ph.filesz) {
			out_offset = ph.offset + (vaddr - ph.vaddr);
			return true;
		}
	}
	return false;
}

std::string format_hex(uint64_t value) {
	char buf[32];
	std::snprintf(buf, sizeof(buf), "0x%llx", static_cast<unsigned long long>(value));
	return std::string(buf);
}

}  // namespace

ElfHeader parse_elf_header(const std::vector<unsigned char> &data) {
	if (data.size() < 16) {
		throw std::runtime_error("file too small to be an ELF header");
	}
	if (!(data[0] == 0x7f && data[1] == 'E' && data[2] == 'L' && data[3] == 'F')) {
		throw std::runtime_error("not an ELF file (bad magic)");
	}

	uint8_t elf_class = data[4];
	if (elf_class != ELF_CLASS_32 && elf_class != ELF_CLASS_64) {
		throw std::runtime_error("unsupported ELF class (expected ELF32 or ELF64)");
	}

	uint8_t endianness = data[5];
	if (endianness != ELF_DATA_LSB && endianness != ELF_DATA_MSB) {
		throw std::runtime_error("unsupported ELF data encoding (expected little-endian or big-endian)");
	}

	const bool is64 = (elf_class == ELF_CLASS_64);
	const bool big_endian = (endianness == ELF_DATA_MSB);
	const size_t min_ehdr = is64 ? 64 : 52;

	if (data.size() < min_ehdr) {
		throw std::runtime_error("file too small to be an ELF header");
	}

	ElfHeader header;
	header.elf_class = elf_class;
	header.endianness = endianness;
	header.version = data[6];
	header.osabi = data[7];
	header.abiversion = data[8];

	header.type = read_u16(data, 16, big_endian);
	header.machine = read_u16(data, 18, big_endian);

	if (is64) {
		header.entry = read_u64(data, 24, big_endian);
		header.phoff = read_u64(data, 32, big_endian);
		header.shoff = read_u64(data, 40, big_endian);
		header.flags = read_u32(data, 48, big_endian);
		header.ehsize = read_u16(data, 52, big_endian);
		header.phentsize = read_u16(data, 54, big_endian);
		header.phnum = read_u16(data, 56, big_endian);
		header.shentsize = read_u16(data, 58, big_endian);
		header.shnum = read_u16(data, 60, big_endian);
		header.shstrndx = read_u16(data, 62, big_endian);
	} else {
		header.entry = static_cast<uint64_t>(read_u32(data, 24, big_endian));
		header.phoff = static_cast<uint64_t>(read_u32(data, 28, big_endian));
		header.shoff = static_cast<uint64_t>(read_u32(data, 32, big_endian));
		header.flags = read_u32(data, 36, big_endian);
		header.ehsize = read_u16(data, 40, big_endian);
		header.phentsize = read_u16(data, 42, big_endian);
		header.phnum = read_u16(data, 44, big_endian);
		header.shentsize = read_u16(data, 46, big_endian);
		header.shnum = read_u16(data, 48, big_endian);
		header.shstrndx = read_u16(data, 50, big_endian);
	}

	return header;
}

std::vector<SectionHeader> parse_section_headers(const std::vector<unsigned char> &data, const ElfHeader &header) {
	std::vector<SectionHeader> sections;
	if (header.shnum == 0) {
		return sections;
	}

	const bool is64 = (header.elf_class == ELF_CLASS_64);
	const bool big_endian = (header.endianness == ELF_DATA_MSB);
	const size_t min_entsize = is64 ? 64 : 40;
	const size_t entsize = (header.shentsize == 0) ? min_entsize : static_cast<size_t>(header.shentsize);
	if (entsize < min_entsize) {
		throw std::runtime_error("invalid section header entry size");
	}
	if (header.shoff == 0) {
		throw std::runtime_error("section header offset is zero with non-zero shnum");
	}

	check_table_bounds(data.size(), header.shoff, header.shnum, entsize, "section header table");

	std::vector<uint32_t> name_offsets;
	name_offsets.reserve(header.shnum);
	sections.reserve(header.shnum);

	for (uint16_t i = 0; i < header.shnum; ++i) {
		size_t off = static_cast<size_t>(header.shoff) + static_cast<size_t>(i) * entsize;
		SectionHeader section;
		uint32_t name_off = read_u32(data, off + 0, big_endian);
		section.type = read_u32(data, off + 4, big_endian);

		if (is64) {
			section.flags = read_u64(data, off + 8, big_endian);
			section.addr = read_u64(data, off + 16, big_endian);
			section.offset = read_u64(data, off + 24, big_endian);
			section.size = read_u64(data, off + 32, big_endian);
			section.link = read_u32(data, off + 40, big_endian);
			section.info = read_u32(data, off + 44, big_endian);
			section.addralign = read_u64(data, off + 48, big_endian);
			section.entsize = read_u64(data, off + 56, big_endian);
		} else {
			section.flags = static_cast<uint64_t>(read_u32(data, off + 8, big_endian));
			section.addr = static_cast<uint64_t>(read_u32(data, off + 12, big_endian));
			section.offset = static_cast<uint64_t>(read_u32(data, off + 16, big_endian));
			section.size = static_cast<uint64_t>(read_u32(data, off + 20, big_endian));
			section.link = read_u32(data, off + 24, big_endian);
			section.info = read_u32(data, off + 28, big_endian);
			section.addralign = static_cast<uint64_t>(read_u32(data, off + 32, big_endian));
			section.entsize = static_cast<uint64_t>(read_u32(data, off + 36, big_endian));
		}

		name_offsets.push_back(name_off);
		sections.push_back(section);
	}

	uint32_t strndx = header.shstrndx;
	if (strndx == 0xffffu && !sections.empty()) {
		strndx = sections[0].link;
	}

	if (strndx != 0) {
		if (strndx >= sections.size()) {
			throw std::runtime_error("section header string table index out of range");
		}
		const SectionHeader &shstrtab = sections[strndx];
		if (shstrtab.type != SHT_NOBITS && shstrtab.size > 0) {
			check_bounds(data.size(), shstrtab.offset, shstrtab.size, "section string table");
		}
		for (size_t i = 0; i < sections.size(); ++i) {
			if (shstrtab.type != SHT_NOBITS && shstrtab.size > 0) {
				sections[i].name = read_cstr_bounded(
					data,
					static_cast<size_t>(shstrtab.offset),
					static_cast<size_t>(shstrtab.size),
					name_offsets[i]);
			}
		}
	}

	return sections;
}

std::vector<ProgramHeader> parse_program_headers(const std::vector<unsigned char> &data, const ElfHeader &header) {
	std::vector<ProgramHeader> segments;
	if (header.phnum == 0) {
		return segments;
	}

	const bool is64 = (header.elf_class == ELF_CLASS_64);
	const bool big_endian = (header.endianness == ELF_DATA_MSB);
	const size_t min_entsize = is64 ? 56 : 32;
	const size_t entsize = (header.phentsize == 0) ? min_entsize : static_cast<size_t>(header.phentsize);
	if (entsize < min_entsize) {
		throw std::runtime_error("invalid program header entry size");
	}
	if (header.phoff == 0) {
		throw std::runtime_error("program header offset is zero with non-zero phnum");
	}

	check_table_bounds(data.size(), header.phoff, header.phnum, entsize, "program header table");
	segments.reserve(header.phnum);

	for (uint16_t i = 0; i < header.phnum; ++i) {
		size_t off = static_cast<size_t>(header.phoff) + static_cast<size_t>(i) * entsize;
		ProgramHeader ph;
		ph.type = read_u32(data, off + 0, big_endian);
		if (is64) {
			ph.flags = read_u32(data, off + 4, big_endian);
			ph.offset = read_u64(data, off + 8, big_endian);
			ph.vaddr = read_u64(data, off + 16, big_endian);
			ph.paddr = read_u64(data, off + 24, big_endian);
			ph.filesz = read_u64(data, off + 32, big_endian);
			ph.memsz = read_u64(data, off + 40, big_endian);
			ph.align = read_u64(data, off + 48, big_endian);
		} else {
			ph.offset = static_cast<uint64_t>(read_u32(data, off + 4, big_endian));
			ph.vaddr = static_cast<uint64_t>(read_u32(data, off + 8, big_endian));
			ph.paddr = static_cast<uint64_t>(read_u32(data, off + 12, big_endian));
			ph.filesz = static_cast<uint64_t>(read_u32(data, off + 16, big_endian));
			ph.memsz = static_cast<uint64_t>(read_u32(data, off + 20, big_endian));
			ph.flags = read_u32(data, off + 24, big_endian);
			ph.align = static_cast<uint64_t>(read_u32(data, off + 28, big_endian));
		}
		segments.push_back(ph);
	}

	return segments;
}

DynamicInfo parse_dynamic_info(const std::vector<unsigned char> &data,
                               const ElfHeader &header,
                               const std::vector<ProgramHeader> &phdrs,
                               const std::vector<SectionHeader> &shdrs) {
	DynamicInfo info;
	uint64_t dyn_off = 0;
	uint64_t dyn_size = 0;
	bool found_dyn = false;

	bool has_strtab = false;
	uint64_t strtab_off = 0;
	uint64_t strtab_size = 0;

	for (const auto &sh : shdrs) {
		if (sh.type == SHT_DYNAMIC && sh.size > 0) {
			dyn_off = sh.offset;
			dyn_size = sh.size;
			found_dyn = true;
			if (sh.link < shdrs.size() && shdrs[sh.link].type == SHT_STRTAB && shdrs[sh.link].size > 0) {
				strtab_off = shdrs[sh.link].offset;
				strtab_size = shdrs[sh.link].size;
				has_strtab = true;
			}
			break;
		}
	}

	if (!found_dyn) {
		for (const auto &ph : phdrs) {
			if (ph.type == PT_DYNAMIC && ph.filesz > 0) {
				dyn_off = ph.offset;
				dyn_size = ph.filesz;
				found_dyn = true;
				break;
			}
		}
	}

	if (!found_dyn) {
		return info;
	}

	check_bounds(data.size(), dyn_off, dyn_size, "dynamic section");

	const bool is64 = (header.elf_class == ELF_CLASS_64);
	const bool big_endian = (header.endianness == ELF_DATA_MSB);
	const size_t entsize = is64 ? 16 : 8;
	const size_t word_size = is64 ? 8 : 4;
	const size_t max_entries = static_cast<size_t>(dyn_size) / entsize;

	uint64_t dt_strtab_vaddr = 0;
	uint64_t dt_strsz = 0;
	bool saw_dt_strtab = false;
	bool saw_dt_strsz = false;

	for (size_t i = 0; i < max_entries; ++i) {
		size_t off = static_cast<size_t>(dyn_off) + i * entsize;
		uint64_t raw_tag = read_word(data, off, is64, big_endian);
		int64_t tag = is64 ? static_cast<int64_t>(raw_tag)
		                   : static_cast<int64_t>(static_cast<int32_t>(static_cast<uint32_t>(raw_tag)));
		uint64_t val = read_word(data, off + word_size, is64, big_endian);

		DynamicEntry entry;
		entry.tag = tag;
		entry.value = val;
		entry.tag_name = dynamic_tag_name(tag);
		info.entries.push_back(entry);

		if (tag == DT_STRTAB) {
			dt_strtab_vaddr = val;
			saw_dt_strtab = true;
		} else if (tag == DT_STRSZ) {
			dt_strsz = val;
			saw_dt_strsz = true;
		} else if (tag == DT_BIND_NOW) {
			info.has_bind_now = true;
		} else if (tag == DT_FLAGS && (val & DF_BIND_NOW) != 0) {
			info.has_bind_now = true;
		} else if (tag == DT_FLAGS_1) {
			if ((val & DF_1_NOW) != 0) {
				info.has_bind_now = true;
			}
			if ((val & DF_1_PIE) != 0) {
				info.has_pie_flag = true;
			}
		}

		if (tag == DT_NULL) {
			break;
		}
	}

	if (!has_strtab) {
		for (const auto &sh : shdrs) {
			if (sh.name == ".dynstr" && sh.type == SHT_STRTAB && sh.size > 0) {
				strtab_off = sh.offset;
				strtab_size = sh.size;
				has_strtab = true;
				break;
			}
		}
	}

	if (!has_strtab && saw_dt_strtab) {
		uint64_t mapped = 0;
		if (vaddr_to_offset(phdrs, dt_strtab_vaddr, mapped) && mapped < data.size()) {
			strtab_off = mapped;
			strtab_size = saw_dt_strsz ? std::min<uint64_t>(dt_strsz, data.size() - mapped)
			                           : (data.size() - mapped);
			has_strtab = true;
		}
	}

	if (has_strtab) {
		check_bounds(data.size(), strtab_off, strtab_size, "dynamic string table");
		for (auto &entry : info.entries) {
			if (entry.tag == DT_NEEDED || entry.tag == DT_SONAME ||
			    entry.tag == DT_RPATH || entry.tag == DT_RUNPATH) {
				entry.string_value = read_cstr_bounded(
					data,
					static_cast<size_t>(strtab_off),
					static_cast<size_t>(strtab_size),
					entry.value);
				if (entry.tag == DT_NEEDED && !entry.string_value.empty()) {
					info.needed.push_back(entry.string_value);
				} else if (entry.tag == DT_SONAME) {
					info.soname = entry.string_value;
				} else if (entry.tag == DT_RPATH) {
					info.rpath = entry.string_value;
				} else if (entry.tag == DT_RUNPATH) {
					info.runpath = entry.string_value;
				}
			}
		}
	}

	return info;
}

SecurityPosture analyze_security(const std::vector<unsigned char> &data,
                                 const ElfHeader &header,
                                 const std::vector<ProgramHeader> &phdrs,
                                 const std::vector<SectionHeader> &shdrs,
                                 const DynamicInfo &dyn) {
	SecurityPosture sec;
	const bool is64 = (header.elf_class == ELF_CLASS_64);
	const bool big_endian = (header.endianness == ELF_DATA_MSB);

	bool has_gnu_stack = false;
	bool gnu_stack_exec = false;
	bool has_gnu_relro = false;

	for (const auto &ph : phdrs) {
		if (ph.type == PT_INTERP && ph.filesz > 0 && ph.offset <= data.size() && ph.filesz <= data.size() - ph.offset) {
			sec.has_interp = true;
			sec.interp = read_cstr_bounded(
				data, static_cast<size_t>(ph.offset), static_cast<size_t>(ph.filesz), 0);
		} else if (ph.type == PT_GNU_STACK) {
			has_gnu_stack = true;
			gnu_stack_exec = ((ph.flags & PF_X) != 0);
		} else if (ph.type == PT_GNU_RELRO) {
			has_gnu_relro = true;
		}
	}

	// PIE
	if (header.type == 2) {
		sec.pie = "Disabled";
		sec.pie_detail = "ET_EXEC (fixed base address)";
	} else if (header.type == 3) {
		if (dyn.has_pie_flag || sec.has_interp) {
			sec.pie = "Enabled";
			sec.pie_detail = dyn.has_pie_flag ? "ET_DYN + DF_1_PIE" : "ET_DYN + PT_INTERP";
		} else {
			sec.pie = "DSO";
			sec.pie_detail = "ET_DYN (shared object)";
		}
	} else if (header.type == 1) {
		sec.pie = "N/A";
		sec.pie_detail = "ET_REL (relocatable object)";
	} else if (header.type == 4) {
		sec.pie = "N/A";
		sec.pie_detail = "ET_CORE (core dump)";
	} else {
		sec.pie = "Unknown";
		sec.pie_detail = type_name(header.type);
	}

	// NX
	if (!has_gnu_stack) {
		sec.nx = "Unknown";
		sec.nx_detail = "no PT_GNU_STACK segment";
	} else if (!gnu_stack_exec) {
		sec.nx = "Enabled";
		sec.nx_detail = "PT_GNU_STACK (non-executable)";
	} else {
		sec.nx = "Disabled";
		sec.nx_detail = "PT_GNU_STACK (executable RWE)";
	}

	// RELRO
	if (!has_gnu_relro) {
		sec.relro = "None";
		sec.relro_detail = "no PT_GNU_RELRO segment";
	} else if (dyn.has_bind_now) {
		sec.relro = "Full";
		sec.relro_detail = "PT_GNU_RELRO + BIND_NOW";
	} else {
		sec.relro = "Partial";
		sec.relro_detail = "PT_GNU_RELRO (lazy binding)";
	}

	// Stack Canary via __stack_chk_fail / __stack_chk_guard in SHT_DYNSYM / SHT_SYMTAB
	bool has_symtab = false;
	bool scanned_any_symtab = false;
	bool found_canary = false;
	std::string canary_source;

	for (const auto &sh : shdrs) {
		if (sh.type == SHT_SYMTAB) {
			has_symtab = true;
		}
		if (found_canary) {
			continue;
		}
		if (sh.type != SHT_DYNSYM && sh.type != SHT_SYMTAB) {
			continue;
		}
		if (sh.size == 0 || sh.link >= shdrs.size()) {
			continue;
		}
		const auto &strtab = shdrs[sh.link];
		if (strtab.type != SHT_STRTAB || strtab.size == 0) {
			continue;
		}
		if (sh.offset > data.size() || sh.size > data.size() - sh.offset) {
			continue;
		}
		if (strtab.offset > data.size() || strtab.size > data.size() - strtab.offset) {
			continue;
		}

		const size_t min_sym_size = is64 ? 24 : 16;
		const size_t sym_entsize = (sh.entsize == 0) ? min_sym_size : static_cast<size_t>(sh.entsize);
		if (sym_entsize < min_sym_size) {
			continue;
		}

		scanned_any_symtab = true;
		const size_t count = static_cast<size_t>(sh.size) / sym_entsize;
		for (size_t i = 0; i < count; ++i) {
			size_t sym_off = static_cast<size_t>(sh.offset) + i * sym_entsize;
			uint32_t st_name = read_u32(data, sym_off, big_endian);
			if (st_name == 0) {
				continue;
			}
			std::string sym_name = read_cstr_bounded(
				data,
				static_cast<size_t>(strtab.offset),
				static_cast<size_t>(strtab.size),
				st_name);
			if (sym_name == "__stack_chk_fail" || sym_name == "__stack_chk_guard") {
				found_canary = true;
				canary_source = sh.name.empty() ? (sh.type == SHT_DYNSYM ? ".dynsym" : ".symtab") : sh.name;
				break;
			}
		}
	}

	sec.stripped = !has_symtab;

	if (found_canary) {
		sec.canary = "Enabled";
		sec.canary_detail = "__stack_chk_fail in " + canary_source;
	} else if (!scanned_any_symtab) {
		sec.canary = "Unknown";
		sec.canary_detail = "no symbol tables (stripped)";
	} else {
		sec.canary = "Disabled";
		sec.canary_detail = "__stack_chk_fail not found";
	}

	return sec;
}

std::string class_name(uint8_t elf_class) {
	if (elf_class == ELF_CLASS_32) return "ELF32";
	if (elf_class == ELF_CLASS_64) return "ELF64";
	return "unknown";
}

std::string endian_name(uint8_t endianness) {
	if (endianness == ELF_DATA_LSB) return "little-endian";
	if (endianness == ELF_DATA_MSB) return "big-endian";
	return "unknown";
}

std::string osabi_name(uint8_t osabi) {
	static const std::unordered_map<uint8_t, std::string> names = {
		{0, "System V"}, {1, "HP-UX"}, {2, "NetBSD"}, {3, "Linux"},
		{6, "Solaris"}, {9, "FreeBSD"}, {12, "OpenBSD"}, {97, "ARM"},
		{255, "Standalone"},
	};
	auto it = names.find(osabi);
	return it != names.end() ? it->second : "unknown";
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
		{0x00, "None"}, {0x02, "SPARC"}, {0x03, "x86"}, {0x08, "MIPS"},
		{0x14, "PowerPC"}, {0x15, "PowerPC64"}, {0x16, "S390"},
		{0x28, "ARM"}, {0x2a, "SuperH"}, {0x32, "IA-64"},
		{0x3e, "x86-64"}, {0xb7, "AArch64"}, {0xf3, "RISC-V"},
		{0xf7, "BPF"}, {0x102, "LoongArch"},
	};
	auto it = names.find(machine);
	return it != names.end() ? it->second : "unknown";
}

std::string section_type_name(uint32_t type) {
	static const std::unordered_map<uint32_t, std::string> names = {
		{0, "NULL"}, {1, "PROGBITS"}, {2, "SYMTAB"}, {3, "STRTAB"},
		{4, "RELA"}, {5, "HASH"}, {6, "DYNAMIC"}, {7, "NOTE"},
		{8, "NOBITS"}, {9, "REL"}, {10, "SHLIB"}, {11, "DYNSYM"},
		{14, "INIT_ARRAY"}, {15, "FINI_ARRAY"}, {16, "PREINIT_ARRAY"},
		{17, "GROUP"}, {18, "SYMTAB_SHNDX"}, {19, "RELR"},
		{0x6ffffff6u, "GNU_HASH"}, {0x6ffffffdu, "VERDEF"},
		{0x6ffffffeu, "VERNEED"}, {0x6fffffffu, "VERSYM"},
	};
	auto it = names.find(type);
	return it != names.end() ? it->second : "OTHER";
}

std::string section_flags_str(uint64_t flags) {
	std::string out;
	if (flags & 0x1) out += 'W';
	if (flags & 0x2) out += 'A';
	if (flags & 0x4) out += 'X';
	if (flags & 0x10) out += 'M';
	if (flags & 0x20) out += 'S';
	if (flags & 0x40) out += 'I';
	if (flags & 0x400) out += 'T';
	return out.empty() ? "-" : out;
}

std::string program_type_name(uint32_t type) {
	static const std::unordered_map<uint32_t, std::string> names = {
		{0, "NULL"}, {1, "LOAD"}, {2, "DYNAMIC"}, {3, "INTERP"},
		{4, "NOTE"}, {5, "SHLIB"}, {6, "PHDR"}, {7, "TLS"},
		{0x6474e550u, "GNU_EH_FRAME"}, {0x6474e551u, "GNU_STACK"},
		{0x6474e552u, "GNU_RELRO"}, {0x6474e553u, "GNU_PROPERTY"},
		{0x6474e554u, "GNU_SFRAME"},
	};
	auto it = names.find(type);
	if (it != names.end()) return it->second;
	return format_hex(type);
}

std::string program_flags_str(uint32_t flags) {
	std::string out;
	out += (flags & PF_R) ? 'R' : '-';
	out += (flags & PF_W) ? 'W' : '-';
	out += (flags & PF_X) ? 'X' : '-';
	return out;
}

std::string dynamic_tag_name(int64_t tag) {
	static const std::unordered_map<int64_t, std::string> names = {
		{0, "NULL"}, {1, "NEEDED"}, {2, "PLTRELSZ"}, {3, "PLTGOT"},
		{4, "HASH"}, {5, "STRTAB"}, {6, "SYMTAB"}, {7, "RELA"},
		{8, "RELASZ"}, {9, "RELAENT"}, {10, "STRSZ"}, {11, "SYMENT"},
		{12, "INIT"}, {13, "FINI"}, {14, "SONAME"}, {15, "RPATH"},
		{16, "SYMBOLIC"}, {17, "REL"}, {18, "RELSZ"}, {19, "RELENT"},
		{20, "PLTREL"}, {21, "DEBUG"}, {22, "TEXTREL"}, {23, "JMPREL"},
		{24, "BIND_NOW"}, {25, "INIT_ARRAY"}, {26, "FINI_ARRAY"},
		{27, "INIT_ARRAYSZ"}, {28, "FINI_ARRAYSZ"}, {29, "RUNPATH"},
		{30, "FLAGS"}, {32, "PREINIT_ARRAY"}, {33, "PREINIT_ARRAYSZ"},
		{35, "RELRSZ"}, {36, "RELR"}, {37, "RELRENT"},
		{0x6ffffef5LL, "GNU_HASH"}, {0x6ffffff0LL, "VERSYM"},
		{0x6ffffff9LL, "RELACOUNT"}, {0x6ffffffaLL, "RELCOUNT"},
		{0x6ffffffbLL, "FLAGS_1"}, {0x6ffffffcLL, "VERDEF"},
		{0x6ffffffdLL, "VERDEFNUM"}, {0x6ffffffeLL, "VERNEED"},
		{0x6fffffffLL, "VERNEEDNUM"},
	};
	auto it = names.find(tag);
	if (it != names.end()) return it->second;
	return format_hex(static_cast<uint64_t>(tag));
}
