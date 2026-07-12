CXX ?= g++
CXXFLAGS = -std=c++17 -O2 -Wall -Wextra

elfinfo: main.cpp elf.cpp elf.h
	$(CXX) $(CXXFLAGS) -o elfinfo main.cpp elf.cpp

test_elf: test_elf.cpp elf.cpp elf.h
	$(CXX) $(CXXFLAGS) -o test_elf test_elf.cpp elf.cpp

test: test_elf
	./test_elf

clean:
	rm -f elfinfo test_elf

.PHONY: test clean
