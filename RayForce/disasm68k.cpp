#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <fstream>
#include <functional>
#include <optional>
#include <regex>
#include <sstream>
#include <string>
#include <unordered_map>
#include <vector>
#include <map>

#include "emu.h"
#include "m68kmusashi.h"
#include "m68kdasm.h"

// #define DUMP_BINARY  1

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
    JUMP_TABLE,
    JUMP_OFFSET_TABLE,
    STRING,
    DATA,
    UNKONWN,
};

static std::string getAddressLabel(offs_t address) {
    char buf[16];
    std::snprintf(buf, sizeof(buf), "_L%06X", address);
    return std::string(buf);
}

struct MemoryBlock {
    BlockKind kind;
    offs_t start;
    offs_t end;
};

struct Config {
    std::unordered_map<offs_t, std::string> equs;
    std::unordered_map<offs_t, std::string> labels;
    std::unordered_map<offs_t, size_t> jumpTable;
    std::unordered_map<offs_t, size_t> jumpOffsetTable;
    std::unordered_map<offs_t, std::string> strings;
    std::unordered_map<offs_t, size_t> datas;
    std::map<int32_t, std::string> globals;
    std::unordered_map<offs_t, std::string> routines;
    std::unordered_map<offs_t, std::string> comments;
};

Config loadConfig(const char* filename) {
    Config config;
    std::ifstream ifs(filename);
    if (!ifs.is_open()) {
        fprintf(stderr, "Error opening config file: %s\n", filename);
        return config;
    }

    std::string line;
    std::string section;
    std::regex reSection(R"(^(\w+):)");
    std::regex reMapEntry(R"(^\s*(\-?0x[0-9a-fA-F]+|\-?[0-9]+):\s*(.*))");
    std::regex reListEntry(R"(^\s+-\s+(0x[0-9a-fA-F]+))");

    while (std::getline(ifs, line)) {
        // Remove comments
        auto commentPos = line.find('#');
        if (commentPos != std::string::npos) {
            line = line.substr(0, commentPos);
        }

        std::smatch m;
        if (std::regex_search(line, m, reSection)) {
            section = m[1].str();
            continue;
        }

        if (section == "equs" || section == "labels" || section == "globals" || section == "routines" || section == "strings" || section == "comments") {
            if (std::regex_search(line, m, reMapEntry)) {
                int32_t val32 = (int32_t)std::stoll(m[1].str(), nullptr, 0);
                std::string entry = m[2].str();

                if (section == "comments") {
                    config.comments[val32] = entry;
                    continue;
                }

                size_t sepPos = entry.find('|');
                std::string name = (sepPos == std::string::npos) ? entry : entry.substr(0, sepPos);
                std::string comment = (sepPos == std::string::npos) ? "" : entry.substr(sepPos + 1);

                auto trim = [](std::string& s) {
                    s.erase(s.begin(), std::find_if(s.begin(), s.end(), [](unsigned char ch) { return !std::isspace(ch); }));
                    s.erase(std::find_if(s.rbegin(), s.rend(), [](unsigned char ch) { return !std::isspace(ch); }).base(), s.end());
                };
                trim(name);
                trim(comment);

                if (section == "equs") config.equs[val32] = name;
                else if (section == "labels") config.labels[val32] = name;
                else if (section == "globals") config.globals[val32] = name;
                else if (section == "routines") config.routines[val32] = name;
                else if (section == "strings") config.strings[val32] = name;

                if (!comment.empty()) {
                    config.comments[val32] = comment;
                }
            }
        } else if (section == "jumpTable" || section == "jumpOffsetTable" || section == "datas") {
            if (std::regex_search(line, m, reMapEntry)) {
                offs_t addr = (offs_t)std::stoll(m[1].str(), nullptr, 0);
                std::string entry = m[2].str();

                size_t pipePos = entry.find('|');
                std::string valAndName = (pipePos == std::string::npos) ? entry : entry.substr(0, pipePos);
                std::string comment = (pipePos == std::string::npos) ? "" : entry.substr(pipePos + 1);

                size_t sepPos = valAndName.find(',');
                std::string valStr = (sepPos == std::string::npos) ? valAndName : valAndName.substr(0, sepPos);
                std::string name = (sepPos == std::string::npos) ? "" : valAndName.substr(sepPos + 1);

                auto trim = [](std::string& s) {
                    s.erase(s.begin(), std::find_if(s.begin(), s.end(), [](unsigned char ch) { return !std::isspace(ch); }));
                    s.erase(std::find_if(s.rbegin(), s.rend(), [](unsigned char ch) { return !std::isspace(ch); }).base(), s.end());
                };
                trim(valStr);
                trim(name);
                trim(comment);

                size_t val = (size_t)std::stoll(valStr, nullptr, 0);
                if (section == "jumpTable") config.jumpTable[addr] = val;
                else if (section == "jumpOffsetTable") config.jumpOffsetTable[addr] = val;
                else config.datas[addr] = val;

                if (name.empty())
                    name = getAddressLabel(addr);
                if (val > 0)
                    config.labels[addr] = name;
                if (!comment.empty()) {
                    config.comments[addr] = comment;
                }
            }
        }
    }
    return config;
}

class Disassembler {
    static constexpr offs_t MIN_ADDRESS = 0x0400;

    std::vector<uint8_t>& buffer;
    std::vector<MemoryBlock> blocks;
    std::set<offs_t> startAddresses;
    std::unordered_map<offs_t, std::string> labels;
    std::unordered_map<offs_t, std::string> comments;
    std::map<offs_t, std::string> equs;
    std::map<int32_t, std::string> globals;

    using CustomHandlingResult = std::pair<offs_t, std::optional<std::vector<std::string>>>;
    std::function<CustomHandlingResult(const std::string&, offs_t)> customHandling;

    std::regex reIndAbsAdr {R"(\$([0-9a-fA-F]{3,}))"}; // Only replace $XXX if it's 3+ digits to avoid replacing small offsets
    std::regex rePcRel {R"(\((\[?)(\-?)\$([0-9a-fA-F]+),PC,)"};
    std::regex reA5Rel {R"(\((\[?)(\-?)\$([0-9a-fA-F]+),A5)"};

protected:
    inline offs_t read16BE(offs_t addr) const {
        if (addr + 1 >= buffer.size())
            return 0;
        return ((offs_t)buffer[addr + 0] << 8) | (offs_t)buffer[addr + 1];
    }

    inline offs_t read32BE(offs_t addr) const {
        if (addr + 3 >= buffer.size())
            return 0;
        return ((offs_t)buffer[addr + 0] << 24) | ((offs_t)buffer[addr + 1] << 16) |
               ((offs_t)buffer[addr + 2] << 8) | (offs_t)buffer[addr + 3];
    }

public:
    Disassembler(std::vector<uint8_t>& buffer_)
        : buffer(buffer_) {

        std::regex reCallPrintInlineString(R"(^jsr\s+\b(PrintInlineString|PrintInlineLargeText)\b)");
        customHandling = [=](const std::string& inst, offs_t address) -> CustomHandlingResult {
            if (std::regex_search(inst, reCallPrintInlineString)) {
                offs_t q = address;
                while (q < buffer.size() && buffer[q++] != '\0')
                    ;
                std::vector<std::string> lines;
                // TODO: Escape character.
                lines.push_back(std::string(".string  \"") + ((char*)&buffer[address]) + '"');
                lines.push_back(std::string(".align 2"));
                if (q & 1)
                    q++;
                return { q, lines };
            }
            return { address, std::nullopt };
        };
    }

    void addStartAddress(offs_t addr) {
        if (addr >= buffer.size())
            return;
        if ((addr & 1) != 0) {
            fprintf(stderr, "addStartAddress: $%06x is odd\n", addr);
        }
        startAddresses.insert(addr);
    }

    void setEqus(const std::unordered_map<offs_t, std::string>& labels_) {
        labels.insert(labels_.begin(), labels_.end());
        equs.insert(labels_.begin(), labels_.end());
    }

    void setLabels(const std::unordered_map<offs_t, std::string>& labels_) {
        for (const auto& [addr, name] : labels_) {
            if (name.empty())
                labels[addr] = getAddressLabel(addr);
            else
                labels[addr] = name;
        }
    }

    void setComments(const std::unordered_map<offs_t, std::string>& comments_) {
        comments.insert(comments_.begin(), comments_.end());
    }

    void setGlobals(const std::map<int32_t, std::string>& globals_) {
        globals = globals_;
    }

    void addMemoryBlock(BlockKind kind, offs_t addr, offs_t size) {
        MemoryBlock block = { kind, addr, addr + size };
        auto it = std::lower_bound(blocks.begin(), blocks.end(), block, [](const auto& a, const auto& b) {
            return a.start < b.start;
        });
        blocks.insert(it, block);
    }

    void setJumpTable(offs_t addr, size_t size) {
        addMemoryBlock(BlockKind::JUMP_TABLE, addr, size);
        if (labels.find(addr) == labels.end())
            labels[addr] = getAddressLabel(addr);
        for (size_t i = 0; i < size; i += 4) {
            offs_t target = read32BE(addr + i);
            if (target >= MIN_ADDRESS && target < buffer.size()) {
                addStartAddress(target);
            }
        }
    }

    void setJumpOffsetTable(offs_t addr, size_t size) {
        addMemoryBlock(BlockKind::JUMP_OFFSET_TABLE, addr, size);
        if (labels.find(addr) == labels.end())
            labels[addr] = getAddressLabel(addr);
        for (size_t i = 0; i < size; i += 2) {
            int16_t offset = (int16_t)read16BE(addr + i);
            offs_t target = (addr + offset) & 0xffffff;
            if (target >= MIN_ADDRESS && target < buffer.size()) {
                addStartAddress(target);
            }
        }
    }

    void addStringStart(offs_t addr, const std::string& name = "") {
        if (addr >= buffer.size())
            return;

        if (!name.empty()) {
            labels[addr] = name;
        } else if (labels.find(addr) == labels.end()) {
            labels[addr] = getAddressLabel(addr);
        }

        offs_t q = addr;
        while (q < buffer.size() && buffer[q] != '\0') {
            q++;
        }

        addMemoryBlock(BlockKind::STRING, addr, q - addr);
    }

    void addData(offs_t addr, size_t size) {
        if (addr >= buffer.size())
            return;

        addMemoryBlock(BlockKind::DATA, addr, size);
    }

    void disassemble() {
        m68k_disassembler dasm(m68k_disassembler::TYPE_68020);
        disasm_data_buffer opcodes(&buffer[0]);
        std::unique_ptr<uint8_t[]> params_buffer(new uint8_t[16]);
        disasm_data_buffer params(params_buffer.get());

        std::vector<offs_t> processedStarts;

        while (!startAddresses.empty()) {
            auto it = startAddresses.begin();
            offs_t pc = *it;
            startAddresses.erase(it);
            if (pc >= buffer.size() || pc < 0 || (pc & 1) != 0)
                continue;
            auto block = isContained(pc);
            if (labels.find(pc) == labels.end()) {
                if (block != nullptr && block->end == block->start)
                    continue;
                labels[pc] = getAddressLabel(pc);
            }
            if (block != nullptr)
                continue;

            analyzeBlock(dasm, opcodes, params, pc);
        }

        // blocks is already maintained in sorted order by start address
    }

    void output(FILE* ofp) {
        m68k_disassembler dasm(m68k_disassembler::TYPE_68020);
        disasm_data_buffer opcodes(&buffer[0]);
        std::unique_ptr<uint8_t[]> params_buffer(new uint8_t[16]);
        disasm_data_buffer params(params_buffer.get());

        std::regex reNonLiteral(R"(\W)");
        if (equs.size() > 0) {
            for (const auto& [addr, name] : equs) {
                if (std::regex_search(name, reNonLiteral))
                    continue;
                char buf[128];
                snprintf(buf, sizeof(buf), "%s:  .equ $%06x", name.c_str(), addr);
                auto itC = comments.find(addr);
                if (itC != comments.end()) {
                    const std::string& c = itC->second;
                    if (c.find("\\n") != std::string::npos) {
                        printMultilineComment(ofp, c, "");
                        fprintf(ofp, "%s\n", buf);
                    } else {
                        fprintf(ofp, "%-44s; %s\n", buf, c.c_str());
                    }
                } else {
                    fprintf(ofp, "%s\n", buf);
                }
            }
            fprintf(ofp, "\n");
        }
        if (globals.size() > 0) {
            for (const auto& [disp, name] : globals) {
                if (std::regex_search(name, reNonLiteral))
                    continue;
                char buf[128];
                snprintf(buf, sizeof(buf), "%s:  .equ %s$%x", name.c_str(), disp < 0 ? "-" : "", disp < 0 ? -disp : disp);
                auto itC = comments.find(static_cast<offs_t>(disp));
                if (itC != comments.end()) {
                    const std::string& c = itC->second;
                    if (c.find("\\n") != std::string::npos) {
                        printMultilineComment(ofp, c, "");
                        fprintf(ofp, "%s\n", buf);
                    } else {
                        fprintf(ofp, "%-44s; %s\n", buf, c.c_str());
                    }
                } else {
                    fprintf(ofp, "%s\n", buf);
                }
            }
            fprintf(ofp, "\n");
        }
        fprintf(ofp, ";; Memory blocks: #%zu\n", blocks.size());
        for (const auto& block : blocks) {
            dumpBlock(ofp, block, dasm, opcodes, params);
        }
    }

private:
    void printMultilineComment(FILE* ofp, const std::string& comment, const char* indent) {
        std::string c = comment;
        size_t pos = 0;
        while ((pos = c.find("\\n", pos)) != std::string::npos) {
            c.replace(pos, 2, "\n");
            pos += 1;
        }
        std::stringstream ss(c);
        std::string line;
        enum { First, Second, Other } state = First;
        while (std::getline(ss, line)) {
            switch (state) {
            case First:
                state = Second;
                if (line.empty())
                    continue;
                // Fallthrough
            case Second:
                if (line.empty()) {
                    fprintf(ofp, "\n");  // 空行出力
                    continue;
                }
                state = Other;
                // Fallthrough
            default:
                fprintf(ofp, "%s;; %s\n", indent, line.c_str());
            }
        }
    }

    void printCommentOnly(FILE* ofp, offs_t addr, bool hasLabel) {
        auto itC = comments.find(addr);
        if (itC == comments.end())
            return;

        const std::string& c = itC->second;
        if (!hasLabel) {
            if (c.find("\\n") == std::string::npos)
                return;
        }

        printMultilineComment(ofp, c, hasLabel ? "" : "    ");
    }

    void printLabelWithComment(FILE* ofp, offs_t addr) {
        auto itL = labels.find(addr);
        bool labelExists = itL != labels.end();
        printCommentOnly(ofp, addr, labelExists);
        if (labelExists) {
#ifndef DUMP_BINARY
            if (itL->second != getAddressLabel(addr))
                fprintf(ofp, "%s:        ;; $%06X\n", itL->second.c_str(), addr);
            else
#endif
                fprintf(ofp, "%s:\n", itL->second.c_str());
        }
    }

    void printEndLineComment(FILE* ofp, offs_t addr) {
        if (labels.find(addr) != labels.end())
            return;

        auto itC = comments.find(addr);
        if (itC != comments.end() && itC->second.find("\\n") == std::string::npos) {
            fprintf(ofp, " ; %s", itC->second.c_str());
        }
    }

    void analyzeBlock(m68k_disassembler& dasm, disasm_data_buffer& opcodes, disasm_data_buffer& params, offs_t startAddress) {
        if (labels.find(startAddress) == labels.end())
            labels[startAddress] = getAddressLabel(startAddress);
        offs_t pc = startAddress;

        std::regex reBra(R"(bra\s+\$([0-9a-fA-F]+))");
        std::regex reBxx(R"(b(eq|ne|cc|cs|ge|gt|hi|le|ls|lt|mi|pl|vc|vs)\s+\$([0-9a-fA-F]+)(;\s+\(\d+\+\))?)");
        std::regex reJmpAbs(R"(jmp\s+\$([0-9a-fA-F]+)(\.[wl])?)");
        std::regex reJmpRel(R"(jmp\s+\([aA][0-7]\))");
        std::regex reDbra(R"(dbra\s+([dD][0-7]),\s*\$([0-9a-fA-F]+))");
        std::regex reJsrAbs(R"(jsr\s+\$([0-9a-fA-F]+)(\.[wl])?)");
        std::regex reJsrRel(R"(jsr\s+\(\$([0-9a-fA-F]+),\s*PC\))");
        std::regex reBsr(R"(bsr\s+\$([0-9a-fA-F]+))");
        std::regex reLeaAbs(R"(lea\s+\$([0-9a-fA-F]+)\.l,\s*([aA][0-7]))");
        std::regex reLeaRel(R"(lea\s+\(\$([0-9a-fA-F]+),\s*PC\),\s*([aA][0-7]))");
        std::regex rePeaRel(R"(pea\s+\(\$([0-9a-fA-F]+),\s*PC\))");
        std::regex reMovea(R"(movea?\.l\s+#\$([0-9a-fA-F]+)\,\s*([aA][0-7]|\(\-?\$[0-9a-fA-F]+,[aA][0-7]\)))");

        // 68020 modes
        std::regex reJmpInd(R"(jmp\s+\(\[?(\-?)\$([0-9a-fA-F]+),PC.*\]?\))");
        std::regex reJsrInd(R"(jsr\s+\(\[?(\-?)\$([0-9a-fA-F]+),PC.*\]?\))");
        std::regex reLeaInd(R"(lea\s+\((\-?)\$?([0-9a-fA-F]+),PC.*,\s*([aA][0-7]))");
        std::regex reMoveInd(R"(movea?\.[lwb]\s+\(\[?(\-?)\$([0-9a-fA-F]+),PC.*)");

        std::string sRts = "rts", sRte = "rte";
        std::regex reIllegal(R"(\b; (ILLEGAL|opcode [01]+)\b)");

        std::regex reStopMark(R"(\b(SuicideTask)\b)");

        bool unknown = false;
        std::set<offs_t> candidates;
        size_t buffer_size = buffer.size();
        while (pc < buffer_size) {
            if (isContained(pc) && pc != startAddress)
                break;

            std::stringstream ss;
            offs_t current_pc = pc;
            offs_t bytes = dasm.disassemble(ss, pc, opcodes, params) & util::disasm_interface::LENGTHMASK;
            auto s = ss.str();
            pc += bytes;

            std::smatch m;
            int k;
            bool isOffset = false, isMove = false;
            if (std::regex_match(s, m, reBra) || std::regex_match(s, m, reJmpAbs)) {
                offs_t target = std::stoul(m[1].str(), nullptr, 16);
                if (target >= MIN_ADDRESS && target < buffer_size) {
                    candidates.insert(target);
                }
                break;
            } else if (std::regex_match(s, reJmpRel)) {
                break;
            } else if (std::regex_match(s, reJmpInd)) {
                // For jmp ([$disp, PC, ...]), the table is at current_pc + 2 + disp
                // But we don't know the count. Just stop for now or maybe add a label.
                break;
            } else if ((k=2, std::regex_match(s, m, reBxx)) ||
                       (k=2, std::regex_match(s, m, reDbra)) ||
                       (k=1, std::regex_match(s, m, reJsrAbs)) ||
                       (k=1, std::regex_match(s, m, reJsrRel)) ||
                       (k=1, std::regex_match(s, m, reBsr)) ||
                       (k=1, std::regex_match(s, m, reLeaAbs) && (isMove=true)) ||
                       (k=1, std::regex_match(s, m, reLeaRel) && (isMove=true)) ||
                       (k=1, std::regex_match(s, m, rePeaRel) && (isMove=true)) ||
                       (k=1, std::regex_match(s, m, reMovea) && (isMove=true)) ||
                       (k=2, isOffset=true, std::regex_match(s, m, reJsrInd)) ||
                       (k=2, isOffset=true, std::regex_match(s, m, reLeaInd)) ||
                       (k=2, isOffset=true, std::regex_match(s, m, reMoveInd) && (isMove=true))) {
                offs_t target = std::stoul(m[k].str(), nullptr, 16);
                if (isOffset) {
                    if (m[k-1] == "-")
                        target = -target;
                    target += current_pc + 2;
                }
                // If it's PC relative, it's not absolute address.
                // But Musashi might output absolute address if it's simple PC relative.
                // For indirect, it outputs the displacement.
                if ((target & 1) != 0) {
                    if (!isMove) {
                        unknown = true;
                        break;
                    }
                } else if (target >= MIN_ADDRESS && target < buffer_size) {
                    // TODO: `move` の場合にはデータ確定にしてしまう
                    candidates.insert(target);
                }
            } else if (std::regex_search(s, reIllegal)) {
                unknown = true;
                break;
            } else if (s == sRts || s == sRte) {
                break;
            }

            replaceLabel(s, current_pc);

            if (std::regex_search(s, reStopMark))
                break;

            const auto customResult = customHandling(s, pc);
            if (customResult.first != pc) {
                pc = customResult.first;
            }
        }
        if (!unknown) {
            for (auto addr : candidates)
                addStartAddress(addr);
        }

        MemoryBlock block = { unknown ? BlockKind::UNKONWN : BlockKind::CODE, startAddress, pc };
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

    MemoryBlock* isContained(offs_t address) {
        auto it = std::upper_bound(blocks.begin(), blocks.end(), address, [](offs_t val, const MemoryBlock& b) {
            return val < b.start;
        });

        if (it != blocks.begin()) {
            auto target = std::prev(it);
            if (address < target->end || (address == target->start && target->end == target->start))
                return &(*target);
        }
        return nullptr;
    }

    void dumpBlock(FILE* ofp, const MemoryBlock& block, m68k_disassembler& dasm, disasm_data_buffer& opcodes, disasm_data_buffer& params) {
        switch (block.kind) {
        case BlockKind::JUMP_TABLE:
            printLabelWithComment(ofp, block.start);
            for (offs_t pc = block.start; pc < block.end; pc += 4) {
                offs_t p = read32BE(pc);
                const auto it = labels.find(p);
                char buf[64];
                if (it != labels.end())
                    snprintf(buf, sizeof(buf), "dc.l   %s", it->second.c_str());
                else
                    snprintf(buf, sizeof(buf), "dc.l   $%08x", p);
#ifdef DUMP_BINARY
                fprintf(ofp, "    %-40s; %06X:", buf, pc);
                for (offs_t b = 0; b < 4; ++b) {
                    if ((b & 1) == 0)
                        fprintf(ofp, " ");
                    fprintf(ofp, "%02X", static_cast<int>(buffer[pc + b]));
                }
                printEndLineComment(ofp, pc);
                fprintf(ofp, "\n");
#else
                fprintf(ofp, "    %s\n", buf);
#endif
            }
            fprintf(ofp, "\n");
            return;
        case BlockKind::JUMP_OFFSET_TABLE:
            printLabelWithComment(ofp, block.start);
            for (offs_t pc = block.start; pc < block.end; pc += 2) {
                int16_t offset = (int16_t)read16BE(pc);
                offs_t p = (block.start + offset) & 0xffffff;
                const auto it = labels.find(p);
                char buf[64];
                if (it != labels.end())
                    snprintf(buf, sizeof(buf), "dc.w   %s-%s", it->second.c_str(), labels[block.start].c_str());
                else
                    snprintf(buf, sizeof(buf), "dc.w   $%04x", (uint16_t)offset);
#ifdef DUMP_BINARY
                fprintf(ofp, "    %-40s; %06X:", buf, pc);
                for (offs_t b = 0; b < 2; ++b) {
                    if ((b & 1) == 0)
                        fprintf(ofp, " ");
                    fprintf(ofp, "%02X", static_cast<int>(buffer[pc + b]));
                }
                printEndLineComment(ofp, pc);
                fprintf(ofp, "\n");
#else
                fprintf(ofp, "    %s\n", buf);
#endif
            }
            fprintf(ofp, "\n");
            return;
        case BlockKind::STRING:
            {
                printLabelWithComment(ofp, block.start);

                char buf[64];
                snprintf(buf, sizeof(buf), ".string \"%s\"", &buffer[block.start]);

#ifdef DUMP_BINARY
                fprintf(ofp, "    %-40s; %06X:\n", buf, block.start);
#else
                fprintf(ofp, "    %s\n", buf);
#endif
                fprintf(ofp, "\n");
            }
            return;
        case BlockKind::DATA:
            {
                offs_t size = block.end - block.start;
                if (size <= 0)
                    return;

                printLabelWithComment(ofp, block.start);

                char buf[64];
                snprintf(buf, sizeof(buf), ".string \"%s\"", &buffer[block.start]);

                std::stringbuf bin;
                offs_t lineStart = block.start;
                constexpr offs_t N = 16;
                for (offs_t i = 0; i + 1 < size; i += 2) {
                    if (i % N == 0) {
                        if (i > 0) {
#ifdef DUMP_BINARY
                            fprintf(ofp, "    %s    ; %06X:\n", bin.str().c_str(), lineStart);
#else
                            fprintf(ofp, "    %s\n", bin.str().c_str());
#endif
                        }
                        lineStart = block.start + i;
                        bin.str("");
                        bin.sputn("dc.w    ", 8);
                    } else {
                        bin.sputn(", ", 2);
                    }
                    uint16_t s = (buffer[block.start + i] << 8) + (buffer[block.start + i + 1]);
                    char hex[16];
                    size_t len = snprintf(hex, sizeof(hex), "$%04x", s);
                    bin.sputn(hex, len);
                }
                if (size >= 2) {
#ifdef DUMP_BINARY
                    fprintf(ofp, "    %s    ; %06X:\n", bin.str().c_str(), lineStart);
#else
                    fprintf(ofp, "    %s\n", bin.str().c_str());
#endif
                }
                if ((size & 1) != 0) {
#ifdef DUMP_BINARY
                    fprintf(ofp, "    dc.b    $%02x    ; %06X:\n", buffer[block.start + size - 1], block.start + size - 1);
#else
                    fprintf(ofp, "    dc.b    $%02x\n", buffer[block.start + size - 1]);
#endif
                }
                fprintf(ofp, "\n");
            }
            return;
        default: break;
        }

        std::regex reA7(R"(A7)");
        std::string sSP = "SP";
        for (offs_t pc = block.start; pc < block.end; ) {
            printLabelWithComment(ofp, pc);

            std::stringstream ss;
            offs_t bytes = dasm.disassemble(ss, pc, opcodes, params) & util::disasm_interface::LENGTHMASK;
            auto s = ss.str();
            std::smatch m;
            s = std::regex_replace(s, reA7, sSP);

            replaceLabel(s, pc);

#ifdef DUMP_BINARY
            fprintf(ofp, "    %-40s", s.c_str());
            fprintf(ofp, "; %06X:", pc);
            for (offs_t b = 0; b < bytes; ++b) {
                if ((b & 1) == 0)
                    fprintf(ofp, " ");
                fprintf(ofp, "%02X", static_cast<int>(buffer[pc + b]));
            }
            printEndLineComment(ofp, pc);
#else
            auto itC = comments.find(pc);
            if ((itC != comments.end() && itC->second.find("\\n") == std::string::npos) &&
                labels.find(pc) == labels.end()) {
                fprintf(ofp, "    %-40s", s.c_str());
                printEndLineComment(ofp, pc);
            } else {
                fprintf(ofp, "    %s", s.c_str());
            }
#endif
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

    void replaceLabel(std::string& s, offs_t pc) {
        std::smatch m;

        // A5-relative label replacement (Global variables)
        std::string a5Result;
        std::string::const_iterator searchStartA5(s.cbegin());
        if (std::regex_search(searchStartA5, s.cend(), m, reA5Rel)) {
            do {
                a5Result += std::string(searchStartA5, m[0].first);
                bool isNegative = m[2].str() != "";
                int32_t val = std::stoul(m[3].str(), nullptr, 16);
                int32_t disp = isNegative ? -val : val;

                auto itG = globals.find(disp);
                if (itG != globals.end()) {
                    a5Result += std::string("(") + m[1].str() + itG->second + ",A5";
                } else {
                    a5Result += m[0].str();
                }
                searchStartA5 = m[0].second;
            } while (std::regex_search(searchStartA5, s.cend(), m, reA5Rel));
            a5Result += std::string(searchStartA5, s.cend());
            s = a5Result;
        }

        // PC-relative label replacement
        std::string pcResult;
        std::string::const_iterator searchStartPc(s.cbegin());
        if (std::regex_search(searchStartPc, s.cend(), m, rePcRel)) {
            do {
                pcResult += std::string(searchStartPc, m[0].first);
                bool isNegative = m[2].str() != "";
                offs_t val = std::stoul(m[3].str(), nullptr, 16);
                offs_t address;
                int32_t disp = isNegative ? -static_cast<int32_t>(val) : static_cast<int32_t>(val);
                address = (pc + 2 + disp) & 0xffffff;

                auto itL = labels.find(address);
                if (itL != labels.end()) {
                    pcResult += std::string("(") + m[1].str() + itL->second + ",PC,";
                } else {
                    char buf[32];
                    snprintf(buf, sizeof(buf), "(%s$%06X,PC,", m[1].str().c_str(), address);
                    pcResult += buf;
                }
                searchStartPc = m[0].second;
            } while (std::regex_search(searchStartPc, s.cend(), m, rePcRel));
            pcResult += std::string(searchStartPc, s.cend());
            s = pcResult;
        }

        std::string::const_iterator searchStart(s.cbegin());
        if (std::regex_search(searchStart, s.cend(), m, reIndAbsAdr)) {
            std::string result;
            do {
                result += std::string(searchStart, m[0].first);
                offs_t value = std::stoul(m[1].str(), nullptr, 16);
                auto itL = labels.find(value);
                if (itL != labels.end()) {
                    result += itL->second;
                } else {
                    result += m[0].str();
                }
                searchStart = m[0].second;
            } while (std::regex_search(searchStart, s.cend(), m, reIndAbsAdr));
            s = result + std::string(searchStart, s.cend());
        }
    }
};

int main(int argc, char *argv[]) {
    if (argc < 3) {
        fprintf(stderr, "Usage: disasm <file> <config.yaml>\n");
        return 1;
    }

    const char *filename = argv[1];
    const char *configFilename = argv[2];
    std::vector<uint8_t> buffer = loadFile(filename);
    Config config = loadConfig(configFilename);

    Disassembler disasm(buffer);
    disasm.setEqus(config.equs);
    disasm.setLabels(config.labels);
    disasm.setComments(config.comments);
    disasm.setGlobals(config.globals);
    disasm.setLabels(config.routines);
    for (const auto& [addr, _count] : config.routines) {
        disasm.addStartAddress(addr);
    }
    for (const auto& [addr, bytes] : config.jumpTable) {
        disasm.setJumpTable(addr, bytes);
    }
    for (const auto& [addr, bytes] : config.jumpOffsetTable) {
        disasm.setJumpOffsetTable(addr, bytes);
    }
    for (const auto& [addr, name] : config.strings) {
        disasm.addStringStart(addr, name);
    }
    for (const auto& [addr, size] : config.datas) {
        disasm.addData(addr, size);
    }
    disasm.disassemble();
    disasm.output(stdout);

    return 0;
}
