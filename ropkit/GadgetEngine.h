#pragma once
#define NOMINMAX
#include <Windows.h>
#include <DbgHelp.h>
#include <filesystem>
#include <iostream>
#include <optional>
#include <string>
#include <vector>
#include <cstdio>
#include <cstdlib>
#include <system_error>
#include <array>
#include <sstream>

#include <algorithm>
#include <cctype>
#include <iomanip>

#pragma comment(lib, "dbghelp.lib")
#pragma comment(lib, "version.lib")

/*
THIS IS NOT MY CODE!!!!!

Tbhis is Juan Sacco's Code. HE is a better programmer than me. 
*/

struct ExpectedSymbol {
    std::string typeAndName;
    std::string contextStruct;
};

struct ParsedSymbolName {
    std::string kind;
    std::string name;
};

struct FoundOffset {
    ParsedSymbolName parsed;
    std::string container;
    unsigned long offset;
    bool isRva;
};

struct SymbolContext {
    HANDLE process;
    DWORD64 moduleBase;
    std::vector<std::wstring> moduleAliases;
};

struct MemberInfo {
    std::string name;
    std::string typeName;
    unsigned long offset;
    bool isBitField;
    unsigned long bitPosition;
    unsigned long bitSize;
};

struct ImageMapping {
    struct Range { size_t start; size_t end; };
    HANDLE file = nullptr;
    HANDLE mapping = nullptr;
    BYTE* view = nullptr;
    size_t size = 0;
    std::vector<Range> execRanges;
};

constexpr ULONG kSymTagUDT = 11;
constexpr ULONG kSymTagEnum = 12;
constexpr ULONG kSymTagPointerType = 14;
constexpr ULONG kSymTagArrayType = 15;
constexpr ULONG kSymTagBaseType = 16;
constexpr ULONG kSymTagTypedef = 20;
constexpr DWORD btVoid = 1;
constexpr DWORD btChar = 2;
constexpr DWORD btWChar = 3;
constexpr DWORD btInt = 6;
constexpr DWORD btUInt = 7;
constexpr DWORD btFloat = 8;
constexpr DWORD btBool = 10;
constexpr DWORD btLong = 13;
constexpr DWORD btULong = 14;
constexpr DWORD btCurrency = 25;
constexpr DWORD btDate = 26;
constexpr DWORD btBSTR = 30;
constexpr DWORD btHresult = 31;

constexpr wchar_t kDefaultNtosPath[] = L"C:\\Windows\\System32\\ntoskrnl.exe";
constexpr wchar_t kDefaultSymbolPath[] = L"srv*C:\\symbols*https://msdl.microsoft.com/download/symbols";

static const std::vector<ExpectedSymbol> kExpectedSymbols = {
    {"_LIST_ENTRY ActiveProcessLinks", "_EPROCESS"},
    {"void * UniqueProcessId", "_EPROCESS"},
    {"_LIST_ENTRY ThreadListHead", "_EPROCESS"},
    {"_PS_PROTECTION Protection", "_EPROCESS"},
    {"_EX_FAST_REF Token", "_EPROCESS"},
    {"_HANDLE_TABLE* ObjectTable", "_EPROCESS"},
    {"_KTRAP_FRAME* TrapFrame", "_KTHREAD"},
    {"uint64_t Rip", "_KTRAP_FRAME"},
    {"_LIST_ENTRY ThreadListEntry", "_ETHREAD"},
    {"_CLIENT_ID Cid", "_ETHREAD"},
    {"EtwThreatIntProvRegHandle", ""},
    {"_ETW_GUID_ENTRY* GuidEntry", ""},
    {"_TRACE_ENABLE_INFO ProviderEnableInfo", ""},
    {"_GUID Guid", "_ETW_GUID_ENTRY"},
};

inline std::optional<std::wstring> GetEnvVar(const wchar_t* name) {
    wchar_t* value = nullptr;
    size_t len = 0;
    if (_wdupenv_s(&value, &len, name) != 0 || value == nullptr) {
        return std::nullopt;
    }
    std::wstring result(value);
    free(value);
    return result;
}

inline std::wstring ToWide(const std::string& value) {
    if (value.empty()) return L"";
    const int sizeNeeded = MultiByteToWideChar(CP_UTF8, 0, value.c_str(), static_cast<int>(value.size()), nullptr, 0);
    std::wstring result(sizeNeeded, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, value.c_str(), static_cast<int>(value.size()), result.data(), sizeNeeded);
    return result;
}


inline std::string ToNarrow(const std::wstring& value) {
    if (value.empty()) return "";
    const int sizeNeeded = WideCharToMultiByte(CP_UTF8, 0, value.c_str(), static_cast<int>(value.size()), nullptr, 0, nullptr, nullptr);
    std::string result(sizeNeeded, '\0');
    WideCharToMultiByte(CP_UTF8, 0, value.c_str(), static_cast<int>(value.size()), result.data(), sizeNeeded, nullptr, nullptr);
    return result;
}


inline std::wstring GetSymbolPath() {
    wchar_t buffer[4096] = {};
    const DWORD len = GetEnvironmentVariableW(L"_NT_SYMBOL_PATH", buffer, static_cast<DWORD>(std::size(buffer)));
    if (len > 0 && len < std::size(buffer)) return std::wstring(buffer, len);
    return kDefaultSymbolPath;
}

inline ParsedSymbolName ParseSymbolName(const std::string& typeAndName) {
    const auto lastSpace = typeAndName.rfind(' ');
    if (lastSpace == std::string::npos) return { "", typeAndName };
    ParsedSymbolName parsed;
    parsed.kind = typeAndName.substr(0, lastSpace);
    parsed.name = typeAndName.substr(lastSpace + 1);
    return parsed;
}
/*
std::string FormatHex(unsigned long value) {
    char buffer[32] = {};
    sprintf_s(buffer, "0x%lX", value);
    return std::string(buffer);
}

std::string FormatHex64(DWORD64 value) {
    char buffer[32] = {};
    sprintf_s(buffer, "0x%llX", static_cast<unsigned long long>(value));
    return std::string(buffer);
}
*/

inline void LoadLocalDebugDlls() {
    wchar_t modulePath[MAX_PATH] = {};
    DWORD len = GetModuleFileNameW(nullptr, modulePath, MAX_PATH);
    if (len == 0 || len == MAX_PATH) return;
    std::filesystem::path exeDir = std::filesystem::path(modulePath).parent_path();
    const std::array<std::wstring, 2> dlls = { L"dbghelp.dll", L"symsrv.dll" };
    for (const auto& dll : dlls) {
        auto candidate = exeDir / dll;
        if (std::filesystem::exists(candidate)) {
            LoadLibraryW(candidate.c_str());
        }
    }
}

inline bool InitializeSymbols(const std::wstring& ntosPath, const std::wstring& symbolPath, SymbolContext& ctx) {
    LoadLocalDebugDlls();
    ctx.process = GetCurrentProcess();
    DWORD symOptions = SYMOPT_DEFERRED_LOADS | SYMOPT_FAIL_CRITICAL_ERRORS | SYMOPT_UNDNAME | SYMOPT_NO_PROMPTS;
    SymSetOptions(symOptions);
    if (!SymInitializeW(ctx.process, symbolPath.c_str(), FALSE)) return false;
    ctx.moduleBase = SymLoadModuleExW(ctx.process, nullptr, ntosPath.c_str(), nullptr, 0, 0, nullptr, 0);
    if (ctx.moduleBase == 0) { SymCleanup(ctx.process); return false; }
    IMAGEHLP_MODULEW64 modInfo = {}; modInfo.SizeOfStruct = sizeof(modInfo);
    if (SymGetModuleInfoW64(ctx.process, ctx.moduleBase, &modInfo)) {
        if (modInfo.ModuleName && wcslen(modInfo.ModuleName) > 0) ctx.moduleAliases.push_back(modInfo.ModuleName);
    }
    ctx.moduleAliases.push_back(L"nt");
    ctx.moduleAliases.push_back(L"ntoskrnl");
    ctx.moduleAliases.push_back(L"ntkrnlmp");
    return true;
}

inline std::optional<std::wstring> GetTypeName(const SymbolContext& ctx, ULONG typeId) {
    PWSTR name = nullptr;
    if (!SymGetTypeInfo(ctx.process, ctx.moduleBase, typeId, TI_GET_SYMNAME, &name) || name == nullptr) return std::nullopt;
    std::wstring result(name);
    LocalFree(name);
    return result;
}

inline std::optional<ULONG> ResolveUdtTypeId(const SymbolContext& ctx, const std::wstring& rawName) {
    std::vector<std::wstring> names;
    const bool hasBang = rawName.find(L'!') != std::wstring::npos;
    auto addVariants = [&](const std::wstring& n) {
        names.push_back(n);
        if (!n.empty() && n.front() != L'_' && n.find(L'!') == std::wstring::npos) names.push_back(L"_" + n);
        else if (!n.empty() && n.front() == L'_' && n.find(L'!') == std::wstring::npos) names.push_back(n.substr(1));
        };
    addVariants(rawName);
    if (!hasBang) {
        for (const auto& alias : ctx.moduleAliases) addVariants(alias + L"!" + rawName);
    }
    for (const auto& candidate : names) {
        std::vector<unsigned char> buffer(sizeof(SYMBOL_INFOW) + MAX_SYM_NAME * sizeof(wchar_t));
        auto sym = reinterpret_cast<PSYMBOL_INFOW>(buffer.data());
        sym->SizeOfStruct = sizeof(SYMBOL_INFOW);
        sym->MaxNameLen = MAX_SYM_NAME;
        if (SymGetTypeFromNameW(ctx.process, ctx.moduleBase, candidate.c_str(), sym)) return sym->TypeIndex;
    }
    return std::nullopt;
}
inline std::string ResolveBaseType(DWORD baseType, DWORD64 length) {
    switch (baseType) {
    case btVoid: return "VOID";
    case btChar: return "CHAR";
    case btWChar: return "WCHAR";
    case btInt:
    case btLong:
        if (length == 1) return "INT8";
        if (length == 2) return "INT16";
        if (length == 4) return "INT32";
        if (length == 8) return "INT64";
        break;
    case btUInt:
        if (length == 1) return "UINT8";
        if (length == 2) return "UINT16";
        if (length == 4) return "UINT32";
        if (length == 8) return "UINT64";
        break;
    case btULong:
        if (length == 1) return "BYTE";
        if (length == 2) return "USHORT";
        if (length == 4) return "ULONG";
        if (length == 8) return "ULONG64";
        break;
    case btFloat:
        if (length == 4) return "float";
        if (length == 8) return "double";
        break;
    case btBool: return "BOOL";
    case btCurrency: return "CURRENCY";
    case btDate: return "DATE";
    case btBSTR: return "BSTR";
    case btHresult: return "HRESULT";
    default: break;
    }
    return "";
}

inline std::string ResolveTypeName(const SymbolContext& ctx, ULONG typeId, int depth = 0) {
    if (depth > 16) return "<type?>";
    DWORD tag = 0;
    if (!SymGetTypeInfo(ctx.process, ctx.moduleBase, typeId, TI_GET_SYMTAG, &tag)) return "<type?>";
    switch (tag) {
    case kSymTagPointerType: {
        ULONG pointee = 0;
        if (SymGetTypeInfo(ctx.process, ctx.moduleBase, typeId, TI_GET_TYPEID, &pointee)) return ResolveTypeName(ctx, pointee, depth + 1) + "*";
        return "void*";
    }
    case kSymTagArrayType: {
        ULONG elemType = 0; DWORD64 count = 0;
        SymGetTypeInfo(ctx.process, ctx.moduleBase, typeId, TI_GET_TYPEID, &elemType);
        SymGetTypeInfo(ctx.process, ctx.moduleBase, typeId, TI_GET_COUNT, &count);
        std::string elemName = ResolveTypeName(ctx, elemType, depth + 1);
        return elemName + "[" + std::to_string(count) + "]";
    }
    case kSymTagBaseType: {
        DWORD base = 0; DWORD64 len = 0;
        SymGetTypeInfo(ctx.process, ctx.moduleBase, typeId, TI_GET_BASETYPE, &base);
        SymGetTypeInfo(ctx.process, ctx.moduleBase, typeId, TI_GET_LENGTH, &len);
        auto name = ResolveBaseType(base, len);
        return name.empty() ? "<type?>" : name;
    }
    case kSymTagUDT:
    case kSymTagEnum:
    case kSymTagTypedef: {
        auto tn = GetTypeName(ctx, typeId);
        return tn.has_value() ? ToNarrow(tn.value()) : "<type?>";
    }
    default: {
        auto tn = GetTypeName(ctx, typeId);
        if (tn.has_value()) return ToNarrow(tn.value());
        return "<type?>";
    }
    }
}

inline bool MapImageFile(const std::wstring& path, ImageMapping& img) {
    img.file = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (img.file == INVALID_HANDLE_VALUE) { img.file = nullptr; return false; }
    img.mapping = CreateFileMappingW(img.file, nullptr, PAGE_READONLY | SEC_IMAGE, 0, 0, nullptr);
    if (!img.mapping) { CloseHandle(img.file); img.file = nullptr; return false; }
    img.view = static_cast<BYTE*>(MapViewOfFile(img.mapping, FILE_MAP_READ, 0, 0, 0));
    if (!img.view) { CloseHandle(img.mapping); CloseHandle(img.file); img.mapping = nullptr; img.file = nullptr; return false; }
    auto nt = ImageNtHeader(img.view);
    if (!nt) { UnmapViewOfFile(img.view); CloseHandle(img.mapping); CloseHandle(img.file); img.view = nullptr; img.mapping = nullptr; img.file = nullptr; return false; }
    img.size = nt->OptionalHeader.SizeOfImage;
    img.execRanges.clear();
    auto sec = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i, ++sec) {
        if (sec->Characteristics & IMAGE_SCN_MEM_EXECUTE) {
            size_t start = sec->VirtualAddress;
            size_t len = sec->Misc.VirtualSize ? sec->Misc.VirtualSize : sec->SizeOfRawData;
            size_t end = start + len;
            if (end > img.size) end = img.size;
            img.execRanges.push_back({ start, end });
        }
    }
    return true;
}

inline void UnmapImageFile(ImageMapping& img) {
    if (img.view) UnmapViewOfFile(img.view);
    if (img.mapping) CloseHandle(img.mapping);
    if (img.file) CloseHandle(img.file);
    img.view = nullptr; img.mapping = nullptr; img.file = nullptr; img.size = 0;
}

struct DecodedInstr {
    size_t length{ 0 };
    std::string text;
    bool isRet{ false };
    bool valid{ false };
};

static const char* kGpr64[16] = {
    "rax","rcx","rdx","rbx","rsp","rbp","rsi","rdi",
    "r8","r9","r10","r11","r12","r13","r14","r15"
};

inline std::string NormalizeGadgetText(const std::string& in) {
    std::string out;
    bool lastSpace = false;
    for (char c : in) {
        if (c == ';' || c == ',' || std::isspace(static_cast<unsigned char>(c))) {
            if (!lastSpace && !out.empty()) { out.push_back(' '); lastSpace = true; }
            continue;
        }
        out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
        lastSpace = false;
    }
    if (!out.empty() && out.back() == ' ') out.pop_back();
    return out;
}

inline bool ParseRegFromOpcode(unsigned char rex, unsigned char base, int& regOut) {
    int idx = base & 0x7;
    if (rex & 0x01) idx |= 0x8; // REX.B
    regOut = idx;
    return idx < 16;
}

inline bool ParseRegReg(unsigned char rex, unsigned char modrm, int& reg, int& rm) {
    int regIdx = ((modrm >> 3) & 7);
    int rmIdx = (modrm & 7);
    if (rex & 0x04) regIdx |= 0x8; // REX.R
    if (rex & 0x01) rmIdx |= 0x8;  // REX.B
    reg = regIdx; rm = rmIdx;
    return reg < 16 && rm < 16;
}

inline DecodedInstr DecodeOne(const BYTE* p, size_t maxLen) {
    DecodedInstr di{};
    if (maxLen == 0) return di;
    size_t idx = 0;
    unsigned char rex = 0;
    // legacy + REX prefixes
    auto isLegacyPrefix = [](unsigned char b) {
        switch (b) {
        case 0xF0: case 0xF2: case 0xF3: // lock/repne/rep
        case 0x2E: case 0x36: case 0x3E: case 0x26: // segment overrides
        case 0x64: case 0x65: // fs/gs
        case 0x66: case 0x67: // operand/address size
            return true;
        default: return false;
        }
        };
    while (idx < maxLen && isLegacyPrefix(p[idx])) idx++;
    while (idx < maxLen && p[idx] >= 0x40 && p[idx] <= 0x4F) {
        rex = p[idx];
        idx++;
    }
    if (idx >= maxLen) return di;
    const unsigned char op = p[idx++];

    auto finish = [&](const std::string& txt, size_t len, bool isRet = false) {
        di.length = len;
        di.text = txt;
        di.isRet = isRet;
        di.valid = true;
        return di;
        };

    // single byte
    if (op >= 0x58 && op <= 0x5F) {
        int reg = 0; ParseRegFromOpcode(rex, op, reg);
        std::ostringstream oss; oss << "pop " << kGpr64[reg];
        return finish(oss.str(), idx);
    }
    if (op >= 0x50 && op <= 0x57) {
        int reg = 0; ParseRegFromOpcode(rex, op, reg);
        std::ostringstream oss; oss << "push " << kGpr64[reg];
        return finish(oss.str(), idx);
    }
    if (op == 0x90) return finish("nop", idx);
    if (op == 0xC3) return finish("ret", idx, true);
    if (op == 0xCB) return finish("retf", idx, true);
    if (op == 0xC2 && idx + 1 < maxLen) {
        uint16_t imm = p[idx] | (p[idx + 1] << 8);
        std::ostringstream oss; oss << "ret " << imm;
        return finish(oss.str(), idx + 2, true);
    }
    if (op == 0xCA && idx + 1 < maxLen) {
        uint16_t imm = p[idx] | (p[idx + 1] << 8);
        std::ostringstream oss; oss << "retf " << imm;
        return finish(oss.str(), idx + 2, true);
    }
    if (op == 0xCC) return finish("int3", idx);
    if (op == 0xC9) return finish("leave", idx);
    if (op == 0x9C) return finish("pushfq", idx);
    if (op == 0x9D) return finish("popfq", idx);

    // two-byte opcodes
    if (op == 0x0F && idx < maxLen) {
        unsigned char op2 = p[idx++];
        if (op2 == 0x05) return finish("syscall", idx);
        if (op2 == 0x30) return finish("wrmsr", idx);
        if (op2 == 0x31) return finish("rdtsc", idx);
        if (op2 == 0x34) return finish("sysenter", idx);
        if (op2 == 0x35) return finish("sysexit", idx);
        if (op2 == 0xAE && idx < maxLen) { // mfence/lfence/sfence via ModRM.reg
            unsigned char modrm = p[idx++];
            unsigned char reg = (modrm >> 3) & 7;
            if (reg == 5) return finish("lfence", idx);
            if (reg == 6) return finish("mfence", idx);
            if (reg == 7) return finish("sfence", idx);
        }
        di.valid = false;
        return di;
    }

    auto regRegOp = [&](const char* mnemonic) -> DecodedInstr {
        if (idx >= maxLen) return di;
        unsigned char modrm = p[idx++];
        unsigned char mod = (modrm >> 6) & 3;
        if (mod != 3) return di; // only reg-reg for gadget clarity
        int reg = 0, rm = 0;
        if (!ParseRegReg(rex, modrm, reg, rm)) return di;
        std::ostringstream oss; oss << mnemonic << " " << kGpr64[rm] << ", " << kGpr64[reg];
        di = finish(oss.str(), idx);
        return di;
        };

    switch (op) {
    case 0x89: return regRegOp("mov");
    case 0x8B: {
        if (idx >= maxLen) break;
        unsigned char modrm = p[idx++];
        unsigned char mod = (modrm >> 6) & 3;
        if (mod != 3) break;
        int reg = 0, rm = 0; if (!ParseRegReg(rex, modrm, reg, rm)) break;
        std::ostringstream oss; oss << "mov " << kGpr64[reg] << ", " << kGpr64[rm];
        return finish(oss.str(), idx);
    }
    case 0x8D: { // lea reg,[reg]
        if (idx >= maxLen) break;
        unsigned char modrm = p[idx++];
        unsigned char mod = (modrm >> 6) & 3;
        if (mod != 3) break;
        int reg = 0, rm = 0; if (!ParseRegReg(rex, modrm, reg, rm)) break;
        std::ostringstream oss; oss << "lea " << kGpr64[reg] << ", [" << kGpr64[rm] << "]";
        return finish(oss.str(), idx);
    }
    case 0x01: return regRegOp("add");
    case 0x29: return regRegOp("sub");
    case 0x31: return regRegOp("xor");
    case 0x33: {
        if (idx >= maxLen) break;
        unsigned char modrm = p[idx++];
        unsigned char mod = (modrm >> 6) & 3;
        if (mod != 3) break;
        int reg = 0, rm = 0; if (!ParseRegReg(rex, modrm, reg, rm)) break;
        std::ostringstream oss; oss << "xor " << kGpr64[reg] << ", " << kGpr64[rm];
        return finish(oss.str(), idx);
    }
    case 0x21: return regRegOp("and");
    case 0x09: return regRegOp("or");
    case 0x39: return regRegOp("cmp");
    case 0xFF: { // jmp/call/push r/m64 (only reg-direct for gadgets)
        if (idx >= maxLen) break;
        unsigned char modrm = p[idx++];
        unsigned char mod = (modrm >> 6) & 3;
        unsigned char regop = (modrm >> 3) & 7;
        if (mod != 3) break; // require register form
        int reg = 0, rm = 0; if (!ParseRegReg(rex, modrm, reg, rm)) break;
        if (regop == 4) { std::ostringstream oss; oss << "jmp " << kGpr64[rm]; return finish(oss.str(), idx, true); }
        if (regop == 2) { std::ostringstream oss; oss << "call " << kGpr64[rm]; return finish(oss.str(), idx); }
        if (regop == 6) { std::ostringstream oss; oss << "push " << kGpr64[rm]; return finish(oss.str(), idx); }
        break;
    }
    default: break;
    }

    // imm to r64 (mov r64, imm32)
    if (op >= 0xB8 && op <= 0xBF) {
        int reg = (op - 0xB8);
        if (rex & 0x01) reg |= 0x8;
        if (idx + 4 > maxLen) return di;
        uint32_t imm = p[idx] | (p[idx + 1] << 8) | (p[idx + 2] << 16) | (p[idx + 3] << 24);
        std::ostringstream oss; oss << "mov " << kGpr64[reg] << ", 0x" << std::hex << std::uppercase << imm;
        return finish(oss.str(), idx + 4);
    }

    return di; // unknown/unsupported
}

inline std::optional<std::string> DescribeGadget(const BYTE* data, size_t len, bool requireRet) {
    std::vector<std::string> parts;
    bool seenRet = false;
    size_t offset = 0;
    for (int i = 0; i < 6 && offset < len; ++i) {
        DecodedInstr di = DecodeOne(data + offset, len - offset);
        if (!di.valid || di.length == 0) break;
        parts.push_back(di.text);
        offset += di.length;
        if (di.isRet) { seenRet = true; break; }
    }
    if (parts.empty()) return std::nullopt;
    if (requireRet && !seenRet) return std::nullopt;
    std::ostringstream oss;
    for (size_t i = 0; i < parts.size(); ++i) {
        if (i) oss << " ; ";
        oss << parts[i];
    }
    return oss.str();
}

inline std::vector<unsigned long> FindGadgetByText(const ImageMapping& img, const std::string& query, bool requireRet) {
    std::vector<unsigned long> hits;
    std::string normQuery = NormalizeGadgetText(query);
    const size_t maxLook = 12;
    auto ranges = img.execRanges;
    if (ranges.empty()) ranges.push_back({ 0, img.size });
    for (const auto& r : ranges) {
        size_t start = r.start;
        size_t end = r.end > img.size ? img.size : r.end;
        if (start >= end) continue;
        for (size_t rva = start; rva + 1 < end; ++rva) {
            auto desc = DescribeGadget(img.view + rva, (std::min)(maxLook, end - rva), requireRet);
            if (!desc.has_value()) continue;
            if (NormalizeGadgetText(desc.value()) == normQuery) {
                hits.push_back(static_cast<unsigned long>(rva));
            }
        }
    }
    return hits;
}

inline std::vector<unsigned long> FindPattern(const ImageMapping& img, const std::vector<BYTE>& pattern) {
    std::vector<unsigned long> results;
    if (!img.view || pattern.empty() || img.size < pattern.size()) return results;
    size_t limit = img.size - pattern.size();
    for (size_t i = 0; i <= limit; ++i) {
        if (memcmp(img.view + i, pattern.data(), pattern.size()) == 0) results.push_back(static_cast<unsigned long>(i));
    }
    return results;
}
inline std::optional<FoundOffset> FindFieldOffsetByTypeId(const SymbolContext& ctx, ULONG typeId, const std::wstring& containerName, const ParsedSymbolName& parsed) {
    DWORD childrenCount = 0;
    if (!SymGetTypeInfo(ctx.process, ctx.moduleBase, typeId, TI_GET_CHILDRENCOUNT, &childrenCount) || childrenCount == 0) return std::nullopt;
    struct LocalFindChildren { DWORD Count; ULONG Start; ULONG ChildId[1]; };
    std::vector<unsigned char> buffer(sizeof(LocalFindChildren) + sizeof(ULONG) * (childrenCount - 1));
    auto params = reinterpret_cast<LocalFindChildren*>(buffer.data());
    params->Count = childrenCount; params->Start = 0;
    if (!SymGetTypeInfo(ctx.process, ctx.moduleBase, typeId, TI_FINDCHILDREN, params)) return std::nullopt;
    for (DWORD i = 0; i < params->Count; ++i) {
        PWSTR childName = nullptr;
        if (!SymGetTypeInfo(ctx.process, ctx.moduleBase, params->ChildId[i], TI_GET_SYMNAME, &childName) || childName == nullptr) continue;
        bool matches = _wcsicmp(childName, ToWide(parsed.name).c_str()) == 0;
        LocalFree(childName);
        if (!matches) continue;
        DWORD offset = 0;
        if (!SymGetTypeInfo(ctx.process, ctx.moduleBase, params->ChildId[i], TI_GET_OFFSET, &offset)) continue;
        return FoundOffset{ parsed, ToNarrow(containerName), offset, false };
    }
    return std::nullopt;
}

inline std::optional<FoundOffset> FindFieldInStruct(const SymbolContext& ctx, const std::wstring& structName, const ParsedSymbolName& parsed) {
    auto resolved = ResolveUdtTypeId(ctx, structName);
    if (!resolved.has_value()) return std::nullopt;
    const ULONG typeId = resolved.value();
    auto containerName = GetTypeName(ctx, typeId);
    return FindFieldOffsetByTypeId(ctx, typeId, containerName.value_or(structName), parsed);
}

inline std::optional<FoundOffset> FindFieldInAnyStruct(const SymbolContext& ctx, const ParsedSymbolName& parsed) {
    struct ScanState { const SymbolContext* ctx; const ParsedSymbolName* parsed; std::optional<FoundOffset> found; } state{ &ctx, &parsed, std::nullopt };
    auto callback = [](PSYMBOL_INFOW symInfo, ULONG, PVOID userContext) -> BOOL {
        auto* st = static_cast<ScanState*>(userContext);
        if (symInfo->Tag != kSymTagUDT) return TRUE;
        const ULONG typeId = symInfo->TypeIndex;
        auto typeNameOpt = GetTypeName(*st->ctx, typeId);
        if (!typeNameOpt.has_value()) return TRUE;
        auto found = FindFieldOffsetByTypeId(*st->ctx, typeId, typeNameOpt.value(), *st->parsed);
        if (found.has_value()) { st->found = found; return FALSE; }
        return TRUE;
        };
    SymEnumTypesW(ctx.process, ctx.moduleBase, callback, &state);
    return state.found;
}

inline std::vector<FoundOffset> FindFieldInAllStructs(const SymbolContext& ctx, const ParsedSymbolName& parsed) {
    struct ScanState { const SymbolContext* ctx; const ParsedSymbolName* parsed; std::vector<FoundOffset> results; } state{ &ctx, &parsed, {} };
    auto callback = [](PSYMBOL_INFOW symInfo, ULONG, PVOID userContext) -> BOOL {
        auto* st = static_cast<ScanState*>(userContext);
        if (symInfo->Tag != kSymTagUDT) return TRUE;
        const ULONG typeId = symInfo->TypeIndex;
        auto typeNameOpt = GetTypeName(*st->ctx, typeId);
        if (!typeNameOpt.has_value()) return TRUE;
        auto found = FindFieldOffsetByTypeId(*st->ctx, typeId, typeNameOpt.value(), *st->parsed);
        if (found.has_value()) st->results.push_back(found.value());
        return TRUE;
        };
    SymEnumTypesW(ctx.process, ctx.moduleBase, callback, &state);
    return state.results;
}

inline std::optional<std::vector<MemberInfo>> DumpStructMembers(const SymbolContext& ctx, const std::wstring& structName) {
    auto resolved = ResolveUdtTypeId(ctx, structName);
    if (!resolved.has_value()) return std::nullopt;
    const ULONG typeId = resolved.value();
    DWORD childrenCount = 0;
    if (!SymGetTypeInfo(ctx.process, ctx.moduleBase, typeId, TI_GET_CHILDRENCOUNT, &childrenCount) || childrenCount == 0) return std::vector<MemberInfo>{};
    struct LocalFindChildren { DWORD Count; ULONG Start; ULONG ChildId[1]; };
    std::vector<unsigned char> cbuffer(sizeof(LocalFindChildren) + sizeof(ULONG) * (childrenCount - 1));
    auto params = reinterpret_cast<LocalFindChildren*>(cbuffer.data());
    params->Count = childrenCount; params->Start = 0;
    if (!SymGetTypeInfo(ctx.process, ctx.moduleBase, typeId, TI_FINDCHILDREN, params)) return std::nullopt;
    std::vector<MemberInfo> members;
    for (DWORD i = 0; i < params->Count; ++i) {
        PWSTR childName = nullptr;
        if (!SymGetTypeInfo(ctx.process, ctx.moduleBase, params->ChildId[i], TI_GET_SYMNAME, &childName) || childName == nullptr) continue;
        std::wstring wChildName(childName); LocalFree(childName);
        DWORD offset = 0; if (!SymGetTypeInfo(ctx.process, ctx.moduleBase, params->ChildId[i], TI_GET_OFFSET, &offset)) continue;
        ULONG typeIdChild = 0; std::string typeNameStr;
        if (SymGetTypeInfo(ctx.process, ctx.moduleBase, params->ChildId[i], TI_GET_TYPEID, &typeIdChild)) typeNameStr = ResolveTypeName(ctx, typeIdChild);
        if (typeNameStr.empty()) { auto tn = GetTypeName(ctx, params->ChildId[i]); if (tn.has_value()) typeNameStr = ToNarrow(tn.value()); }
        ULONG bitPos = 0; ULONGLONG bitLen = 0; bool isBitField = SymGetTypeInfo(ctx.process, ctx.moduleBase, params->ChildId[i], TI_GET_BITPOSITION, &bitPos) == TRUE;
        if (isBitField) SymGetTypeInfo(ctx.process, ctx.moduleBase, params->ChildId[i], TI_GET_LENGTH, &bitLen);
        members.push_back(MemberInfo{ ToNarrow(wChildName), typeNameStr, offset, isBitField, bitPos, static_cast<unsigned long>(bitLen) });
    }
    return members;
}

inline std::optional<FoundOffset> FindGlobal(const SymbolContext& ctx, const ParsedSymbolName& parsed) {
    std::vector<unsigned char> buffer(sizeof(SYMBOL_INFOW) + MAX_SYM_NAME * sizeof(wchar_t));
    auto symInfo = reinterpret_cast<PSYMBOL_INFOW>(buffer.data());
    symInfo->SizeOfStruct = sizeof(SYMBOL_INFOW);
    symInfo->MaxNameLen = MAX_SYM_NAME;
    const std::wstring nameOnly = ToWide(parsed.name);
    const std::wstring modPrefixed = L"nt!" + nameOnly;
    if (SymFromNameW(ctx.process, modPrefixed.c_str(), symInfo) || SymFromNameW(ctx.process, nameOnly.c_str(), symInfo)) {
        DWORD64 rva = symInfo->Address - symInfo->ModBase;
        return FoundOffset{ parsed, "GLOBAL", static_cast<unsigned long>(rva), true };
    }
    return std::nullopt;
}

struct SymbolResult {
    ULONG64 rva;
    ULONG size;
};

inline std::optional<SymbolResult> GetSymbolInfo(const SymbolContext& ctx, const std::string& name) {
    std::vector<unsigned char> buffer(sizeof(SYMBOL_INFOW) + MAX_SYM_NAME * sizeof(wchar_t));
    auto symInfo = reinterpret_cast<PSYMBOL_INFOW>(buffer.data());
    symInfo->SizeOfStruct = sizeof(SYMBOL_INFOW);
    symInfo->MaxNameLen = MAX_SYM_NAME;

    std::wstring modPrefixed = L"nt!" + ToWide(name);
    if (SymFromNameW(ctx.process, modPrefixed.c_str(), symInfo) ||
        SymFromNameW(ctx.process, ToWide(name).c_str(), symInfo)) {

        return SymbolResult{
            static_cast<ULONG64>(symInfo->Address - symInfo->ModBase),
            symInfo->Size
        };
    }
    return std::nullopt;
}