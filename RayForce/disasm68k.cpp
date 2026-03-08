#include <cstdint>
#include <cstdio>

#include <map>
#include <unordered_map>
#include <vector>
#include <regex>
#include <iostream>
#include <sstream>
#include <algorithm>
#include <functional>
#include <optional>

#include "emu.h"
#include "m68kmusashi.h"
#include "m68kdasm.h"

class disasm_data_buffer : public util::disasm_interface::data_buffer {
    uint8_t* memory;

public:
    disasm_data_buffer(uint8_t* memory_) : memory(memory_) {}

    virtual u8 r8(offs_t pc) const override { return memory[pc]; }
    virtual u16 r16(offs_t pc) const override { return memory[pc] << 8 | memory[pc + 1]; }
    virtual u32 r32(offs_t pc) const override { return memory[pc] << 24 | memory[pc + 1] << 16 | memory[pc + 2] << 8 | memory[pc + 3]; }
    virtual u64 r64(offs_t pc) const override { return ((u64)r32(pc) << 32) | (u64)r32(pc + 4); }
};

std::vector<uint8_t> loadFile(const char* filename) {
    FILE *fp = std::fopen(filename, "rb");
    if (fp == nullptr) {
        fprintf(stderr, "Error opening file: %s\n", filename);
        std::exit(1);
    }

    std::fseek(fp, 0, SEEK_END);
    long filesize = std::ftell(fp);
    std::fseek(fp, 0, SEEK_SET);
    std::vector<uint8_t> buffer(filesize);
    size_t read_bytes = std::fread(&buffer[0], 1, filesize, fp);
    if (read_bytes != filesize) {
        fprintf(stderr, "Error reading file: %s\n", filename);
        std::fclose(fp);
        std::exit(1);
    }
    std::fclose(fp);
    return buffer;
}

enum class BlockKind {
    CODE,
    DATA,
    JUMP_TABLE,
};

struct MemoryBlock {
    BlockKind kind;
    offs_t start;
    offs_t end;
};

class Disassembler {
    std::vector<uint8_t>& buffer;
    std::vector<MemoryBlock> blocks;
    std::vector<offs_t> startAddresses;
    std::unordered_map<offs_t, std::string> labels;

    using CustomHandlingResult = std::pair<offs_t, std::optional<std::vector<std::string>>>;
    std::function<CustomHandlingResult(const std::string&, offs_t)> customHandling;

protected:
    inline offs_t read32BE(offs_t addr) const {
        if (addr + 3 >= buffer.size())
            return 0;
        return ((offs_t)buffer[addr + 0] << 24) | ((offs_t)buffer[addr + 1] << 16) |
               ((offs_t)buffer[addr + 2] << 8) | (offs_t)buffer[addr + 3];
    }

public:
    Disassembler(std::vector<uint8_t>& buffer_)
        : buffer(buffer_) {

        std::regex reCallPrintErrorMessage(R"(^jsr\s+PrintErrorMessage\.l)");
        customHandling = [=](const std::string& inst, offs_t address) -> CustomHandlingResult {
            if (std::regex_search(inst, reCallPrintErrorMessage)) {
                offs_t q = address;
                while (q < buffer.size() && buffer[q] != '\0') {
                    q++;
                }
                q++;
                if (q & 1)
                    q++;
                std::vector<std::string> lines;
                // TODO: Escape character.
                lines.push_back(std::string(".string  \"") + ((char*)&buffer[address]) + '"');
                return { q, lines };
            }
            return { address, std::nullopt };
        };
    }

    void addStartAddress(offs_t addr) {
        if (addr >= buffer.size())
            return;
        startAddresses.push_back(addr);
    }

    void setLabels(const std::unordered_map<offs_t, std::string>& labels_) {
        labels = labels_;
    }

    void setJumpTable(offs_t addr, size_t count) {
        MemoryBlock block = { BlockKind::JUMP_TABLE, addr, addr + static_cast<offs_t>(count * 4) };
        blocks.push_back(block);
        if (labels.find(addr) == labels.end())
            labels[addr] = getAddressLabel(addr);
        for (size_t i = 0; i < count; ++i) {
            offs_t target = read32BE(addr + i * 4);
            if (target > 0 && target < buffer.size()) {
                addStartAddress(target);
            }
        }
    }

    void disassemble() {
        m68k_disassembler dasm(m68k_disassembler::TYPE_68020);
        disasm_data_buffer opcodes(&buffer[0]);
        std::unique_ptr<uint8_t[]> params_buffer(new uint8_t[16]);
        disasm_data_buffer params(params_buffer.get());

        std::vector<offs_t> processedStarts;

        while (!startAddresses.empty()) {
            offs_t pc = startAddresses.back();
            startAddresses.pop_back();
            if (pc >= buffer.size() || pc < 0)
                continue;
            if (labels.find(pc) == labels.end())
                labels[pc] = getAddressLabel(pc);
            if (isContained(pc))
                continue;

            analyzeBlock(dasm, opcodes, params, pc);
        }

        std::sort(blocks.begin(), blocks.end(), [](const auto& a, const auto& b) {
            return a.start < b.start;
        });

        FILE *ofp = stdout;
        fprintf(ofp, ";; Memory blocks: #%zu\n", blocks.size());
        for (const auto& block : blocks) {
            dumpBlock(ofp, block, dasm, opcodes, params);
        }
    }

private:
    static std::string getAddressLabel(offs_t address) {
        char buf[16];
        std::snprintf(buf, sizeof(buf), "_L%06X", address);
        return std::string(buf);
    }

    void analyzeBlock(m68k_disassembler& dasm, disasm_data_buffer& opcodes, disasm_data_buffer& params, offs_t startAddress) {
        if (labels.find(startAddress) == labels.end())
            labels[startAddress] = getAddressLabel(startAddress);
        offs_t pc = startAddress;

        std::regex reBra(R"(bra\s+\$([0-9a-fA-F]+))");
        std::regex reBxx(R"(b(eq|ne|cc|cs|ge|gt|hi|le|ls|lt|mi|pl|vc|vs)\s+\$([0-9a-fA-F]+))");
        std::regex reJmpAbs(R"(jmp\s+\$([0-9a-fA-F]+)(\.[wl])?)");
        std::regex reJmpRel(R"(jmp\s+\([aA][0-7]\))");
        std::regex reDbra(R"(dbra\s+([dD][0-7]),\s*\$([0-9a-fA-F]+))");
        std::regex reJsrAbs(R"(jsr\s+\$([0-9a-fA-F]+)(\.[wl])?)");
        std::regex reJsrRel(R"(jsr\s+\(\$([0-9a-fA-F]+),\s*PC\))");
        std::regex reBsr(R"(bsr\s+\$([0-9a-fA-F]+))");
        std::regex reLea(R"(lea\s+\(\$([0-9a-fA-F]+),\s*PC\),\s*([aA][0-7]))");

        // 68020 modes
        std::regex reJmpInd(R"(jmp\s+\(\[?\$([0-9a-fA-F]+),PC.*\]?\))");
        std::regex reJsrInd(R"(jsr\s+\(\[?\$([0-9a-fA-F]+),PC.*\]?\))");
        std::regex reLeaInd(R"(lea\s+\(\$?([0-9a-fA-F]+),PC.*,\s*([aA][0-7]))");

        std::string sRts = "rts", sRte = "rte";
        std::regex reIllegal(R"(ILLEGAL)");

        std::regex reAdr(R"(\$([0-9a-fA-F]+))");

        bool isData = false;
        while (pc < buffer.size()) {
            if (isContained(pc) && pc != startAddress)
                break;

            std::stringstream ss;
            offs_t current_pc = pc;
            off_t bytes = dasm.disassemble(ss, pc, opcodes, params) & util::disasm_interface::LENGTHMASK;
            auto s = ss.str();
            pc += bytes;

            std::smatch m;
            int k;
            if (std::regex_match(s, m, reBra) || std::regex_match(s, m, reJmpAbs)) {
                offs_t target = std::stoul(m[1].str(), nullptr, 16);
                addStartAddress(target);
                break;
            } else if (std::regex_match(s, m, reJmpRel)) {
                break;
            } else if (std::regex_match(s, m, reJmpInd)) {
                // For jmp ([$disp, PC, ...]), the table is at current_pc + 2 + disp
                // But we don't know the count. Just stop for now or maybe add a label.
                break;
            } else if ((k=2, std::regex_match(s, m, reBxx)) ||
                       (k=2, std::regex_match(s, m, reDbra)) ||
                       (k=1, std::regex_match(s, m, reJsrAbs)) ||
                       (k=1, std::regex_match(s, m, reJsrRel)) ||
                       (k=1, std::regex_match(s, m, reBsr)) ||
                       (k=1, std::regex_match(s, m, reLea)) ||
                       (k=1, std::regex_match(s, m, reJsrInd)) ||
                       (k=1, std::regex_match(s, m, reLeaInd))) {
                offs_t target = std::stoul(m[k].str(), nullptr, 16);
                // If it's PC relative, it's not absolute address.
                // But Musashi might output absolute address if it's simple PC relative.
                // For indirect, it outputs the displacement.
                if (target < buffer.size()) {
                    // Try to guess if it's absolute or relative.
                    // If it's small, it might be a displacement.
                    // This is risky.
                    addStartAddress(target);
                }
            } else if (std::regex_search(s, m, reIllegal)) {
                isData = true;
                break;
            } else if (s == sRts || s == sRte) {
                break;
            }

            const auto customResult = customHandling(s, pc);
            if (customResult.first != pc) {
                pc = customResult.first;
            }
        }

        MemoryBlock block = { isData ? BlockKind::DATA : BlockKind::CODE, startAddress, pc };
        insertBlock(block);
    }

    void insertBlock(const MemoryBlock& newBlock) {
        for (auto it = blocks.begin(); it != blocks.end(); ++it) {
            if (newBlock.start < it->start) {
                if (newBlock.end <= it->start) {
                    blocks.insert(it, newBlock);
                    return;
                }
                it->start = newBlock.start;
                if (it->end < newBlock.end) it->end = newBlock.end;
                return;
            }
            if (newBlock.start < it->end) {
                if (it->end < newBlock.end) it->end = newBlock.end;
                return;
            }
        }
        blocks.push_back(newBlock);
    }

    bool isContained(offs_t address) {
        for (const auto& block : blocks) {
            if (address >= block.start && address < block.end)
                return true;
        }
        return false;
    }

    void dumpBlock(FILE* ofp, const MemoryBlock& block, m68k_disassembler& dasm, disasm_data_buffer& opcodes, disasm_data_buffer& params) {
        if (block.kind == BlockKind::JUMP_TABLE) {
            fprintf(ofp, "%s:\n", labels[block.start].c_str());
            for (offs_t pc = block.start; pc < block.end; pc += 4) {
                offs_t p = read32BE(pc);
                const auto it = labels.find(p);
                char buf[64];
                if (it != labels.end())
                    snprintf(buf, sizeof(buf), ".dc.l   %s", it->second.c_str());
                else
                    snprintf(buf, sizeof(buf), ".dc.l   $%08x", p);
                fprintf(ofp, "    %-40s; %06X:", buf, pc);
                for (off_t b = 0; b < 4; ++b) {
                    if ((b & 1) == 0)
                        fprintf(ofp, " ");
                    fprintf(ofp, "%02X", static_cast<int>(buffer[pc + b]));
                }
                fprintf(ofp, "\n");
            }
            fprintf(ofp, "\n");
            return;
        }

        std::regex reAdr(R"(\$([0-9a-fA-F]{3,}))"); // Only replace $XXX if it's 3+ digits to avoid replacing small offsets
        std::regex reA7(R"(A7)");
        std::string sSP = "SP";
        for (offs_t pc = block.start; pc < block.end; ) {
            auto it = labels.find(pc);
            if (it != labels.end()) {
                fprintf(ofp, "%s:\n", it->second.c_str());
            }

            std::stringstream ss;
            off_t bytes = dasm.disassemble(ss, pc, opcodes, params) & util::disasm_interface::LENGTHMASK;
            auto s = ss.str();
            std::smatch m;
            s = std::regex_replace(s, reA7, sSP);

            // Smarter label replacement
            std::string result;
            std::string::const_iterator searchStart(s.cbegin());
            while (std::regex_search(searchStart, s.cend(), m, reAdr)) {
                result += std::string(searchStart, m[0].first);
                offs_t value = std::stoul(m[1].str(), nullptr, 16);
                auto itL = labels.find(value);
                if (itL != labels.end()) {
                    result += itL->second;
                } else {
                    result += m[0].str();
                }
                searchStart = m[0].second;
            }
            result += std::string(searchStart, s.cend());
            s = result;

            fprintf(ofp, "    %-40s; %06X:", s.c_str(), pc);
            for (off_t b = 0; b < bytes; ++b) {
                if ((b & 1) == 0)
                    fprintf(ofp, " ");
                fprintf(ofp, "%02X", static_cast<int>(buffer[pc + b]));
            }
            fprintf(ofp, "\n");
            pc += bytes;

            const auto customResult = customHandling(s, pc);
            if (customResult.first != pc) {
                if (customResult.second) {
                    for (const auto& line : *customResult.second) {
                        fprintf(ofp, "    %s\n", line.c_str());
                    }
                }
                pc = customResult.first;
            }
        }
        fprintf(ofp, "\n");
    }
};

int main(int argc, char *argv[]) {
    if (argc < 2) {
        fprintf(stderr, "Usage: disasm <file>\n");
        return 1;
    }

    const char *filename = argv[1];
    std::vector<uint8_t> buffer = loadFile(filename);

    // TODO: JSONなどで設定できるようにする
    std::unordered_map<offs_t, std::string> labels = {
        { 0x400000, "RAM_TOP" },
        { 0x440000, "PALET_RAM" },
        { 0x4a0000, "CONTROL_RAM" },
        { 0x4c0000, "TIMER_RAM" },
        { 0x600000, "SPRITE_RAM" },
        { 0x61c000, "TEXT_RAM" },
        { 0x61e000, "CHARA_RAM" },
        { 0x620000, "LINE_RAM" },
        { 0x630000, "PIVOT_RAM" },
        { 0x660000, "CONTROL00_RAM" },
        { 0x660010, "CONTROL01_RAM" },

        { 0x000400, "OnBoot" },
        { 0x000A7C, "MakeReset" },
        { 0x000A98, "Interrupt_Nop" },
        { 0x0017FE, "RunCheckRam" },
        { 0x001832, "runCheckRamFailed" },
        { 0x001836, "RunCheckPaletRam" },
        { 0x00186E, "runCheckPaletRamFailed" },
        { 0x001870, "checkRamWord" },
        { 0x001892, "RunCheckRamLong" },
        { 0x001a2e, "Interrupt2_BUS_ERROR" },
        { 0x001a64, "Interrupt3_ADDRESS_ERROR" },
        { 0x001a9e, "Interrupt4_ILLEGAL_INST" },
        { 0x001ad8, "Interrupt5_ZERO_DIVIDE" },
        { 0x001b10, "Interrupt6_CHK_INSTRUCTION" },
        { 0x001b4c, "Interrupt7_TRAP_V" },
        { 0x001B80, "Interrupt8_PRIVILEDGE_INST" },
        { 0x001BBC, "Interrupt9_TRACE_FLAG_SET" },
        { 0x001BF8, "Interrupt10_1010_EMULATE" },
        { 0x001C32, "Interrupt11_1111_EMULATE" },
        { 0x001C6C, "PrintCpuStatus" },
        { 0x001D58, "PrintErrorMessage" },
        { 0x001E64, "PrintHex4" },  // 4hex = 16bit
        { 0x0026AA, "ClearPfRam" },
        { 0x00273A, "ClearTextRam" },
        { 0x002914, "ClearRam" },
        { 0x003742, "CheckCoinIncrement" },  // 解析してもらった結果：(-$5d7e,A5)がコインが投入されたか？(-$5d9c,A5)がコイン枚数？

        { 0x001D56, "Halt1" },
        { 0x003B8C, "Halt2" },
    };
    std::map<offs_t, size_t> jumpTable = {
        { 0x000000, 0x80 / 4 },
        { 0x001746, 0x58 / 4 },
        { 0x002B4C, 3 },
        { 0x005D8C, 8 },
        { 0x012AC4, 26-2 },
        { 0x012F78, 40 }, // lea (disp, PC, index)
        { 0x0130D4, 8 },
        { 0x025D0E, 4 },
        { 0x02BCE4, 4 },
        { 0x02C004, 4 },
        { 0x032748, 4 },
    };

    Disassembler disasm(buffer);
    disasm.setLabels(labels);
    for (const auto& [addr, count] : jumpTable) {
        disasm.setJumpTable(addr, count);
    }
    disasm.disassemble();

    return 0;
}
