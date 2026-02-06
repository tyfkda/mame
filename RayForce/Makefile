ROOT_DIR:=..
SRC_DIR:=$(ROOT_DIR)/src

INCDIRS:=-I$(SRC_DIR)/emu -I$(SRC_DIR)/lib/util \
 	-I$(SRC_DIR)/osd -I$(SRC_DIR)/devices/cpu/m68000 -I$(ROOT_DIR)/3rdparty
LIBS:=-L$(ROOT_DIR)/build/osx_clang/bin/x64/Debug \
	-L$(ROOT_DIR)/build/osx_clang/bin/x64/Debug/mame_mame \
	-ldasm -lutils

CXXFLAGS:=-std=c++17 -Wno-ignored-reference-qualifiers

.PHONY: all
all:	disasm68k

.PHONY: clean
clean:
	rm -rf disasm68k rayforce_main_rom.bin

disasm68k:	disasm68k.cpp
	$(CXX) -o $@ $(CXXFLAGS) $(INCDIRS) $< $(LIBS)
