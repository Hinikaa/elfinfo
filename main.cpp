#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <unistd.h>
#include <vector>

#include "elf.h"

namespace {

constexpr const char *ELFINFO_VERSION = "2.0.0";

struct Options {
	bool show_segments = false;
	bool show_sections = false;
	bool show_dynamic = false;
	bool show_security = false;
	bool show_all = false;
	bool json = false;
	bool no_color = false;
	bool force_color = false;
	bool help = false;
	bool version = false;
	std::string path;
};

struct Colors {
	bool enabled = false;
	const char *reset = "";
	const char *bold = "";
	const char *dim = "";
	const char *accent = "";
	const char *cyan = "";
	const char *green = "";
	const char *yellow = "";
	const char *red = "";
	const char *blue = "";
};

Colors make_colors(const Options &opts) {
	Colors c;
	if (opts.json || opts.no_color) {
		return c;
	}
	const char *no_color_env = std::getenv("NO_COLOR");
	if (no_color_env != nullptr && no_color_env[0] != '\0') {
		return c;
	}
	bool use_color = opts.force_color;
	if (!use_color) {
		const char *force_env = std::getenv("FORCE_COLOR");
		if (force_env != nullptr && force_env[0] != '\0' && std::strcmp(force_env, "0") != 0) {
			use_color = true;
		} else {
			use_color = (isatty(STDOUT_FILENO) == 1);
		}
	}
	if (!use_color) {
		return c;
	}
	c.enabled = true;
	c.reset = "\x1b[0m";
	c.bold = "\x1b[1m";
	c.dim = "\x1b[90m";
	c.accent = "\x1b[1;35m";
	c.cyan = "\x1b[36m";
	c.green = "\x1b[1;32m";
	c.yellow = "\x1b[1;33m";
	c.red = "\x1b[1;31m";
	c.blue = "\x1b[34m";
	return c;
}

std::vector<unsigned char> read_file(const std::string &path) {
	std::ifstream f(path, std::ios::binary);
	if (!f) {
		throw std::runtime_error("cannot open '" + path + "'");
	}
	std::vector<unsigned char> data;
	char buf[65536];
	while (f.read(buf, sizeof(buf)) || f.gcount() > 0) {
		data.insert(data.end(), reinterpret_cast<unsigned char *>(buf),
		            reinterpret_cast<unsigned char *>(buf) + f.gcount());
		if (!f) {
			break;
		}
	}
	if (f.bad()) {
		throw std::runtime_error("error reading '" + path + "'");
	}
	return data;
}

std::string sanitize_text(const std::string &s) {
	std::string out;
	out.reserve(s.size());
	for (unsigned char ch : s) {
		if (ch < 0x20 || ch == 0x7f) {
			out.push_back('?');
		} else {
			out.push_back(static_cast<char>(ch));
		}
	}
	return out;
}

std::string json_escape(const std::string &s) {
	std::string out;
	out.reserve(s.size() + 8);
	for (unsigned char ch : s) {
		switch (ch) {
			case '"': out += "\\\""; break;
			case '\\': out += "\\\\"; break;
			case '\b': out += "\\b"; break;
			case '\f': out += "\\f"; break;
			case '\n': out += "\\n"; break;
			case '\r': out += "\\r"; break;
			case '\t': out += "\\t"; break;
			default:
				if (ch < 0x20) {
					char hex[8];
					std::snprintf(hex, sizeof(hex), "\\u%04x", static_cast<unsigned int>(ch));
					out += hex;
				} else {
					out.push_back(static_cast<char>(ch));
				}
		}
	}
	return out;
}

std::string to_hex(uint64_t val) {
	char buf[32];
	std::snprintf(buf, sizeof(buf), "0x%llx", static_cast<unsigned long long>(val));
	return std::string(buf);
}

std::string pad_right(const std::string &s, size_t width) {
	if (s.size() >= width) {
		return s;
	}
	return s + std::string(width - s.size(), ' ');
}

const char *status_color(const Colors &c, const std::string &status) {
	if (!c.enabled) return "";
	if (status == "Enabled" || status == "Full") return c.green;
	if (status == "Partial" || status == "DSO" || status == "N/A" || status == "Unknown") return c.yellow;
	if (status == "Disabled" || status == "None") return c.red;
	return c.cyan;
}

void print_usage() {
	std::cout
		<< "elfinfo - fast ELF32/ELF64 binary inspector and security posture analyzer\n\n"
		<< "Usage:\n"
		<< "  elfinfo [options] <path>\n\n"
		<< "Options:\n"
		<< "  -l, --segments    Show program headers (segments)\n"
		<< "  -S, --sections    Show section headers (default if no view flag given)\n"
		<< "  -d, --dynamic     Show dynamic section and DT_NEEDED shared libraries\n"
		<< "      --security    Show binary security posture (PIE, NX, RELRO, Canary)\n"
		<< "  -a, --all         Show all headers, segments, sections, dynamic, and security\n"
		<< "      --json        Emit structured JSON output\n"
		<< "      --no-color    Disable colored output (also honors NO_COLOR)\n"
		<< "      --color       Force colored output\n"
		<< "  -h, --help        Show this help message and exit\n"
		<< "  -v, --version     Show version information and exit\n";
}

bool parse_args(int argc, char **argv, Options &opts, std::string &err) {
	bool stop_flags = false;
	for (int i = 1; i < argc; ++i) {
		std::string arg = argv[i];
		if (!stop_flags && arg == "--") {
			stop_flags = true;
			continue;
		}
		if (!stop_flags && arg.size() > 1 && arg[0] == '-') {
			if (arg == "-h" || arg == "--help") {
				opts.help = true;
			} else if (arg == "-v" || arg == "--version") {
				opts.version = true;
			} else if (arg == "-l" || arg == "--segments") {
				opts.show_segments = true;
			} else if (arg == "-S" || arg == "--sections") {
				opts.show_sections = true;
			} else if (arg == "-d" || arg == "--dynamic") {
				opts.show_dynamic = true;
			} else if (arg == "--security") {
				opts.show_security = true;
			} else if (arg == "-a" || arg == "--all") {
				opts.show_all = true;
			} else if (arg == "--json") {
				opts.json = true;
			} else if (arg == "--no-color") {
				opts.no_color = true;
			} else if (arg == "--color") {
				opts.force_color = true;
			} else if (arg.size() > 2 && arg[1] != '-') {
				// Combined short flags like -ld or -al
				for (size_t j = 1; j < arg.size(); ++j) {
					char ch = arg[j];
					if (ch == 'l') opts.show_segments = true;
					else if (ch == 'S') opts.show_sections = true;
					else if (ch == 'd') opts.show_dynamic = true;
					else if (ch == 'a') opts.show_all = true;
					else if (ch == 'h') opts.help = true;
					else if (ch == 'v') opts.version = true;
					else {
						err = std::string("unknown option '-") + ch + "'";
						return false;
					}
				}
			} else {
				err = "unknown option '" + arg + "'";
				return false;
			}
		} else {
			if (!opts.path.empty()) {
				err = "unexpected extra argument '" + arg + "'";
				return false;
			}
			opts.path = arg;
		}
	}
	return true;
}

void print_json(const Options &opts,
                const ElfHeader &header,
                const std::vector<ProgramHeader> &phdrs,
                const std::vector<SectionHeader> &shdrs,
                const DynamicInfo &dyn,
                const SecurityPosture &sec,
                bool show_sec,
                bool show_seg,
                bool show_dyn,
                bool show_sect) {
	std::cout << "{\n";
	std::cout << "  \"file\": \"" << json_escape(opts.path) << "\",\n";
	std::cout << "  \"header\": {\n";
	std::cout << "    \"class\": \"" << json_escape(class_name(header.elf_class)) << "\",\n";
	std::cout << "    \"endianness\": \"" << json_escape(endian_name(header.endianness)) << "\",\n";
	std::cout << "    \"osabi\": \"" << json_escape(osabi_name(header.osabi)) << "\",\n";
	std::cout << "    \"type\": \"" << json_escape(type_name(header.type)) << "\",\n";
	std::cout << "    \"machine\": \"" << json_escape(machine_name(header.machine)) << "\",\n";
	std::cout << "    \"entry\": \"" << to_hex(header.entry) << "\",\n";
	std::cout << "    \"phoff\": " << header.phoff << ",\n";
	std::cout << "    \"shoff\": " << header.shoff << ",\n";
	std::cout << "    \"phnum\": " << header.phnum << ",\n";
	std::cout << "    \"shnum\": " << header.shnum << ",\n";
	std::cout << "    \"shstrndx\": " << header.shstrndx;
	if (sec.has_interp) {
		std::cout << ",\n    \"interpreter\": \"" << json_escape(sec.interp) << "\"\n";
	} else {
		std::cout << "\n";
	}
	std::cout << "  }";

	if (show_sec) {
		std::cout << ",\n  \"security\": {\n";
		std::cout << "    \"pie\": \"" << json_escape(sec.pie) << "\",\n";
		std::cout << "    \"pie_detail\": \"" << json_escape(sec.pie_detail) << "\",\n";
		std::cout << "    \"nx\": \"" << json_escape(sec.nx) << "\",\n";
		std::cout << "    \"nx_detail\": \"" << json_escape(sec.nx_detail) << "\",\n";
		std::cout << "    \"relro\": \"" << json_escape(sec.relro) << "\",\n";
		std::cout << "    \"relro_detail\": \"" << json_escape(sec.relro_detail) << "\",\n";
		std::cout << "    \"canary\": \"" << json_escape(sec.canary) << "\",\n";
		std::cout << "    \"canary_detail\": \"" << json_escape(sec.canary_detail) << "\",\n";
		std::cout << "    \"stripped\": " << (sec.stripped ? "true" : "false") << "\n";
		std::cout << "  }";
	}

	if (show_seg) {
		std::cout << ",\n  \"segments\": [\n";
		for (size_t i = 0; i < phdrs.size(); ++i) {
			const auto &ph = phdrs[i];
			std::cout << "    {\n";
			std::cout << "      \"type\": \"" << json_escape(program_type_name(ph.type)) << "\",\n";
			std::cout << "      \"flags\": \"" << json_escape(program_flags_str(ph.flags)) << "\",\n";
			std::cout << "      \"offset\": \"" << to_hex(ph.offset) << "\",\n";
			std::cout << "      \"vaddr\": \"" << to_hex(ph.vaddr) << "\",\n";
			std::cout << "      \"paddr\": \"" << to_hex(ph.paddr) << "\",\n";
			std::cout << "      \"filesz\": " << ph.filesz << ",\n";
			std::cout << "      \"memsz\": " << ph.memsz << ",\n";
			std::cout << "      \"align\": \"" << to_hex(ph.align) << "\"\n";
			std::cout << "    }" << (i + 1 < phdrs.size() ? "," : "") << "\n";
		}
		std::cout << "  ]";
	}

	if (show_dyn) {
		std::cout << ",\n  \"dynamic\": {\n";
		std::cout << "    \"needed\": [";
		for (size_t i = 0; i < dyn.needed.size(); ++i) {
			std::cout << "\"" << json_escape(dyn.needed[i]) << "\"";
			if (i + 1 < dyn.needed.size()) std::cout << ", ";
		}
		std::cout << "],\n";
		if (!dyn.soname.empty()) {
			std::cout << "    \"soname\": \"" << json_escape(dyn.soname) << "\",\n";
		}
		if (!dyn.rpath.empty()) {
			std::cout << "    \"rpath\": \"" << json_escape(dyn.rpath) << "\",\n";
		}
		if (!dyn.runpath.empty()) {
			std::cout << "    \"runpath\": \"" << json_escape(dyn.runpath) << "\",\n";
		}
		std::cout << "    \"entries\": [\n";
		for (size_t i = 0; i < dyn.entries.size(); ++i) {
			const auto &e = dyn.entries[i];
			std::cout << "      {\"tag\": \"" << json_escape(e.tag_name)
			          << "\", \"value\": \"" << to_hex(e.value) << "\"";
			if (!e.string_value.empty()) {
				std::cout << ", \"name\": \"" << json_escape(e.string_value) << "\"";
			}
			std::cout << "}" << (i + 1 < dyn.entries.size() ? "," : "") << "\n";
		}
		std::cout << "    ]\n";
		std::cout << "  }";
	}

	if (show_sect) {
		std::cout << ",\n  \"sections\": [\n";
		for (size_t i = 0; i < shdrs.size(); ++i) {
			const auto &sh = shdrs[i];
			std::cout << "    {\n";
			std::cout << "      \"name\": \"" << json_escape(sh.name) << "\",\n";
			std::cout << "      \"type\": \"" << json_escape(section_type_name(sh.type)) << "\",\n";
			std::cout << "      \"flags\": \"" << json_escape(section_flags_str(sh.flags)) << "\",\n";
			std::cout << "      \"address\": \"" << to_hex(sh.addr) << "\",\n";
			std::cout << "      \"offset\": \"" << to_hex(sh.offset) << "\",\n";
			std::cout << "      \"size\": " << sh.size << "\n";
			std::cout << "    }" << (i + 1 < shdrs.size() ? "," : "") << "\n";
		}
		std::cout << "  ]";
	}

	std::cout << "\n}\n";
}

void print_full_header(const ElfHeader &header, const SecurityPosture &sec, const Colors &c) {
	std::cout << c.bold << "Class:           " << c.reset
	          << class_name(header.elf_class) << " (" << endian_name(header.endianness) << ")\n";
	std::cout << c.bold << "Type:            " << c.reset << type_name(header.type) << "\n";
	std::cout << c.bold << "Machine:         " << c.reset << machine_name(header.machine) << "\n";
	std::cout << c.bold << "Entry point:     " << c.reset << c.cyan << to_hex(header.entry) << c.reset << "\n";
	std::cout << c.bold << "Program headers: " << c.reset << header.phnum
	          << c.dim << " (at offset " << to_hex(header.phoff) << ")" << c.reset << "\n";
	std::cout << c.bold << "Section headers: " << c.reset << header.shnum
	          << c.dim << " (at offset " << to_hex(header.shoff) << ")" << c.reset << "\n";
	if (sec.has_interp && !sec.interp.empty()) {
		std::cout << c.bold << "Interpreter:     " << c.reset << sanitize_text(sec.interp) << "\n";
	}
}

void print_compact_banner(const std::string &path, const ElfHeader &header, const Colors &c) {
	std::cout << c.bold << "File: " << c.reset << sanitize_text(path) << " "
	          << c.dim << "(" << class_name(header.elf_class) << ", "
	          << endian_name(header.endianness) << ", "
	          << type_name(header.type) << ", "
	          << machine_name(header.machine) << ")" << c.reset << "\n";
}

void print_security_table(const SecurityPosture &sec, const Colors &c) {
	std::cout << "\n" << c.accent << "Security Posture" << c.reset << "\n";
	struct Row {
		const char *label;
		const std::string &status;
		const std::string &detail;
	};
	const Row rows[] = {
		{"PIE", sec.pie, sec.pie_detail},
		{"NX", sec.nx, sec.nx_detail},
		{"RELRO", sec.relro, sec.relro_detail},
		{"Stack Canary", sec.canary, sec.canary_detail},
	};
	for (const auto &r : rows) {
		std::cout << "  " << c.cyan << pad_right(r.label, 14) << c.reset
		          << status_color(c, r.status) << pad_right(r.status, 11) << c.reset
		          << c.dim << sanitize_text(r.detail) << c.reset << "\n";
	}
	std::cout << "  " << c.cyan << pad_right("Symbols", 14) << c.reset
	          << (sec.stripped ? c.yellow : c.dim)
	          << pad_right(sec.stripped ? "Stripped" : "Present", 11) << c.reset
	          << c.dim << (sec.stripped ? "no .symtab section" : ".symtab present") << c.reset << "\n";
}

void print_segments_table(const std::vector<ProgramHeader> &phdrs, const Colors &c) {
	std::cout << "\n" << c.accent << "Program Headers (" << phdrs.size() << ")" << c.reset << "\n";
	if (phdrs.empty()) {
		std::cout << c.dim << "  (none)" << c.reset << "\n";
		return;
	}
	std::cout << "  " << c.bold
	          << pad_right("Type", 15)
	          << pad_right("Flags", 7)
	          << pad_right("Offset", 12)
	          << pad_right("VirtAddr", 16)
	          << pad_right("FileSiz", 12)
	          << pad_right("MemSiz", 12)
	          << "Align" << c.reset << "\n";
	for (const auto &ph : phdrs) {
		std::string tname = program_type_name(ph.type);
		std::string fstr = program_flags_str(ph.flags);
		const char *tcol = (ph.type == 1) ? c.cyan : ((ph.type == 0x6474e551u || ph.type == 0x6474e552u) ? c.accent : "");
		const char *fcol = (ph.flags & 0x1) ? ((ph.flags & 0x2) ? c.red : c.yellow) : c.green;
		std::cout << "  "
		          << tcol << pad_right(tname, 15) << c.reset
		          << fcol << pad_right(fstr, 7) << c.reset
		          << pad_right(to_hex(ph.offset), 12)
		          << pad_right(to_hex(ph.vaddr), 16)
		          << pad_right(to_hex(ph.filesz), 12)
		          << pad_right(to_hex(ph.memsz), 12)
		          << to_hex(ph.align) << "\n";
	}
}

void print_dynamic_section(const DynamicInfo &dyn, const Colors &c) {
	std::cout << "\n" << c.accent << "Shared Libraries (" << dyn.needed.size() << ")" << c.reset << "\n";
	if (dyn.needed.empty()) {
		std::cout << c.dim << "  (none)" << c.reset << "\n";
	} else {
		for (const auto &lib : dyn.needed) {
			std::cout << "  " << c.green << "•" << c.reset << " " << sanitize_text(lib) << "\n";
		}
	}
	if (!dyn.soname.empty()) {
		std::cout << "  " << c.cyan << "SONAME:  " << c.reset << sanitize_text(dyn.soname) << "\n";
	}
	if (!dyn.rpath.empty()) {
		std::cout << "  " << c.cyan << "RPATH:   " << c.reset << sanitize_text(dyn.rpath) << "\n";
	}
	if (!dyn.runpath.empty()) {
		std::cout << "  " << c.cyan << "RUNPATH: " << c.reset << sanitize_text(dyn.runpath) << "\n";
	}

	std::cout << "\n" << c.accent << "Dynamic Entries (" << dyn.entries.size() << ")" << c.reset << "\n";
	if (dyn.entries.empty()) {
		std::cout << c.dim << "  (none)" << c.reset << "\n";
		return;
	}
	std::cout << "  " << c.bold
	          << pad_right("Tag", 16)
	          << pad_right("Value", 18)
	          << "Details" << c.reset << "\n";
	for (const auto &e : dyn.entries) {
		std::string detail;
		if (!e.string_value.empty()) {
			detail = sanitize_text(e.string_value);
		} else if (e.tag == 30) {
			if (e.value & 0x8) detail = "BIND_NOW";
		} else if (e.tag == 0x6ffffffb) {
			std::string flags;
			if (e.value & 0x1) flags += "NOW ";
			if (e.value & 0x08000000) flags += "PIE ";
			if (!flags.empty()) {
				flags.pop_back();
				detail = flags;
			}
		}
		const char *tag_col = (e.tag == 1) ? c.cyan : c.reset;
		std::cout << "  " << tag_col << pad_right(e.tag_name, 16) << c.reset
		          << pad_right(to_hex(e.value), 18)
		          << c.dim << detail << c.reset << "\n";
	}
}

void print_sections_table(const std::vector<SectionHeader> &sections, const Colors &c) {
	size_t name_w = 20;
	for (const auto &s : sections) {
		name_w = std::max(name_w, std::min<size_t>(s.name.size() + 2, 28));
	}
	std::cout << "\n" << c.accent << "Section Headers (" << sections.size() << ")" << c.reset << "\n";
	if (sections.empty()) {
		std::cout << c.dim << "  (none)" << c.reset << "\n";
		return;
	}
	std::cout << "  " << c.bold
	          << pad_right("Name", name_w)
	          << pad_right("Type", 14)
	          << pad_right("Flags", 7)
	          << pad_right("Address", 14)
	          << pad_right("Offset", 12)
	          << "Size" << c.reset << "\n";
	for (const auto &s : sections) {
		std::string sname = sanitize_text(s.name);
		std::string tname = section_type_name(s.type);
		std::string fstr = section_flags_str(s.flags);
		const char *ncol = (s.flags & 0x4) ? c.cyan : c.reset;
		std::cout << "  "
		          << ncol << pad_right(sname, name_w) << c.reset
		          << pad_right(tname, 14)
		          << c.dim << pad_right(fstr, 7) << c.reset
		          << pad_right(to_hex(s.addr), 14)
		          << pad_right(to_hex(s.offset), 12)
		          << s.size << "\n";
	}
}

}  // namespace

int main(int argc, char **argv) {
	Options opts;
	std::string err;
	if (!parse_args(argc, argv, opts, err)) {
		std::cerr << "error: " << err << "\n";
		std::cerr << "try 'elfinfo --help'\n";
		return 1;
	}

	if (opts.help) {
		print_usage();
		return 0;
	}
	if (opts.version) {
		std::cout << "elfinfo " << ELFINFO_VERSION << "\n";
		return 0;
	}
	if (opts.path.empty()) {
		std::cerr << "usage: elfinfo [options] <path>\n";
		std::cerr << "try 'elfinfo --help'\n";
		return 1;
	}

	const bool explicit_view = opts.show_segments || opts.show_sections || opts.show_dynamic || opts.show_security || opts.show_all;
	const bool show_sec = opts.show_all || opts.show_security;
	const bool show_seg = opts.show_all || opts.show_segments;
	const bool show_dyn = opts.show_all || opts.show_dynamic;
	const bool show_sect = opts.show_all || opts.show_sections || !explicit_view;

	std::vector<unsigned char> data;
	try {
		data = read_file(opts.path);
	} catch (const std::exception &e) {
		std::cerr << "error: " << e.what() << "\n";
		return 1;
	}

	ElfHeader header;
	std::vector<SectionHeader> sections;
	std::vector<ProgramHeader> segments;
	DynamicInfo dyn;
	SecurityPosture sec;

	try {
		header = parse_elf_header(data);
		sections = parse_section_headers(data, header);
		segments = parse_program_headers(data, header);
		dyn = parse_dynamic_info(data, header, segments, sections);
		sec = analyze_security(data, header, segments, sections, dyn);
	} catch (const std::exception &e) {
		std::cerr << "error: " << e.what() << "\n";
		return 1;
	}

	if (opts.json) {
		print_json(opts, header, segments, sections, dyn, sec, show_sec, show_seg, show_dyn, show_sect);
		return 0;
	}

	Colors c = make_colors(opts);
	const bool compact_only = (show_sec || show_dyn) && !show_seg && !show_sect && !opts.show_all;
	if (compact_only) {
		print_compact_banner(opts.path, header, c);
	} else {
		print_full_header(header, sec, c);
	}

	if (show_sec) {
		print_security_table(sec, c);
	}
	if (show_seg) {
		print_segments_table(segments, c);
	}
	if (show_dyn) {
		print_dynamic_section(dyn, c);
	}
	if (show_sect) {
		print_sections_table(sections, c);
	}

	return 0;
}
