// ELF header + section table lister. See elf.h for scope (ELF64 LE only).
#include <cstdio>
#include <fstream>
#include <iostream>
#include <iterator>
#include <vector>

#include "elf.h"

static std::vector<unsigned char> read_file(const std::string &path) {
	std::ifstream f(path, std::ios::binary);
	if (!f) {
		throw std::runtime_error("cannot open '" + path + "'");
	}
	return std::vector<unsigned char>(std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>());
}

int main(int argc, char **argv) {
	if (argc != 2) {
		std::cerr << "usage: elfinfo <path>\n";
		return 1;
	}

	std::vector<unsigned char> data;
	try {
		data = read_file(argv[1]);
	} catch (const std::exception &e) {
		std::cerr << "error: " << e.what() << "\n";
		return 1;
	}

	ElfHeader header;
	try {
		header = parse_elf_header(data);
	} catch (const std::exception &e) {
		std::cerr << "error: " << e.what() << "\n";
		return 1;
	}

	std::printf("Type:        %s\n", type_name(header.type).c_str());
	std::printf("Machine:     %s\n", machine_name(header.machine).c_str());
	std::printf("Entry point: 0x%llx\n", static_cast<unsigned long long>(header.entry));
	std::printf("Program headers: %u (at offset 0x%llx)\n", header.phnum,
	            static_cast<unsigned long long>(header.phoff));
	std::printf("Section headers: %u (at offset 0x%llx)\n", header.shnum,
	            static_cast<unsigned long long>(header.shoff));

	std::vector<SectionHeader> sections;
	try {
		sections = parse_section_headers(data, header);
	} catch (const std::exception &e) {
		std::cerr << "error reading sections: " << e.what() << "\n";
		return 1;
	}

	std::printf("\n%-20s %-10s %-12s %-10s %s\n", "Name", "Type", "Address", "Offset", "Size");
	for (const auto &section : sections) {
		std::printf("%-20s %-10s 0x%-10llx 0x%-8llx %llu\n", section.name.c_str(), section_type_name(section.type).c_str(),
		            static_cast<unsigned long long>(section.addr), static_cast<unsigned long long>(section.offset),
		            static_cast<unsigned long long>(section.size));
	}

	return 0;
}
