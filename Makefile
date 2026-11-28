CXX ?= g++
CXXFLAGS ?= -std=c++17 -O2 -Wall -Wextra -Wpedantic
PREFIX ?= /usr/local
BINDIR ?= $(PREFIX)/bin

.PHONY: all test install clean

all: elfinfo

elfinfo: main.o elf.o
	$(CXX) $(CXXFLAGS) $(LDFLAGS) -o $@ $^

main.o: main.cpp elf.h
	$(CXX) $(CXXFLAGS) -c -o $@ $<

elf.o: elf.cpp elf.h
	$(CXX) $(CXXFLAGS) -c -o $@ $<

test_elf: test_elf.o elf.o
	$(CXX) $(CXXFLAGS) $(LDFLAGS) -o $@ $^

test_elf.o: test_elf.cpp elf.h
	$(CXX) $(CXXFLAGS) -c -o $@ $<

test: all test_elf
	./test_elf
	./elfinfo --help | grep -q -- "--security"
	./elfinfo --version | grep -q "elfinfo "
	./elfinfo ./elfinfo | grep -q "Section Headers"
	./elfinfo -l --no-color ./elfinfo | grep -q "Program Headers"
	./elfinfo -d --no-color ./elfinfo | grep -q "Shared Libraries"
	./elfinfo --security --no-color ./elfinfo | grep -q "Security Posture"
	./elfinfo -a --json ./elfinfo | grep -q '"security"'
	NO_COLOR=1 ./elfinfo --security ./elfinfo | grep -q "PIE"
	! ./elfinfo /nonexistent/binary/path 2>/dev/null
	@echo "CLI integration tests: ok"

install: all
	install -d $(DESTDIR)$(BINDIR)
	install -m 755 elfinfo $(DESTDIR)$(BINDIR)/elfinfo

clean:
	rm -f elfinfo test_elf *.o
