#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <tlhelp32.h>
#include <MinHook.h>
#include <cstdint>
#include <cstdio>
#include <cstdarg>
#include <string>
#include <vector>
#include <cstdlib>

struct lua_State;

using luau_load_t    = int  (*)(lua_State*, const char*, const char*, size_t, int);
using luau_compile_t = char* (*)(const char*, size_t, void*, size_t*);
using lua_pcall_t    = int  (*)(lua_State*, int, int, int);
using lua_settop_t   = void (*)(lua_State*, int);

static uintptr_t      g_base = 0;
static size_t         g_imageSize = 0;
static lua_State*     g_L = nullptr;

static luau_load_t    o_load = nullptr;
static luau_compile_t g_compile = nullptr;
static lua_pcall_t    g_pcall = nullptr;
static lua_settop_t   g_settop = nullptr;

static std::wstring   g_dir;      // <LOCALAPPDATA>\vortex-injector
static std::wstring   g_scripts;  // ...\scripts
static std::wstring   g_log;

// ─────────────────────────── утилиты ───────────────────────────
static void logf(const char* fmt, ...)
{
    if (g_log.empty()) return;
    FILE* f = nullptr;
    if (_wfopen_s(&f, g_log.c_str(), L"a") != 0 || !f) return;
    va_list ap; va_start(ap, fmt);
    vfprintf(f, fmt, ap);
    va_end(ap);
    fputc('\n', f);
    fclose(f);
}

static void initPaths()
{
    wchar_t buf[MAX_PATH];
    GetEnvironmentVariableW(L"LOCALAPPDATA", buf, MAX_PATH);
    g_dir = std::wstring(buf) + L"\\vortex-injector";
    CreateDirectoryW(g_dir.c_str(), nullptr);
    g_scripts = g_dir + L"\\scripts";
    CreateDirectoryW(g_scripts.c_str(), nullptr);
    g_log = g_dir + L"\\payload.log";
}

static void* scanRange(const uint8_t* start, const uint8_t* end, const char* pattern, const char* mask)
{
    const size_t len = strlen(mask);
    for (const uint8_t* p = start; p + len <= end; ++p) {
        bool ok = true;
        for (size_t i = 0; i < len; ++i) {
            if (mask[i] == 'x' && p[i] != (uint8_t)pattern[i]) { ok = false; break; }
        }
        if (ok) return (void*)p;
    }
    return nullptr;
}

// ищем только в исполняемых секциях
static std::vector<std::pair<uint8_t*, uint8_t*>> textRanges()
{
    std::vector<std::pair<uint8_t*, uint8_t*>> out;
    auto* dos = (IMAGE_DOS_HEADER*)g_base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return out;
    auto* nt = (IMAGE_NT_HEADERS*)(g_base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return out;

    g_imageSize = nt->OptionalHeader.SizeOfImage;

    auto* sec = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i, ++sec) {
        if (sec->Characteristics & IMAGE_SCN_MEM_EXECUTE) {
            out.emplace_back((uint8_t*)(g_base + sec->VirtualAddress),
                             (uint8_t*)(g_base + sec->VirtualAddress + sec->Misc.VirtualSize));
        }
    }
    return out;
}

// ─────────────────────── поиск сигнатур ───────────────────────
// Якорь: константа магии байткода Luau "\x1BLua" = 0x61754C1B
static std::vector<void*> findBytecodeMagic()
{
    std::vector<void*> hits;
    for (auto [begin, end] : textRanges()) {
        const uint8_t* p = begin;
        while ((p = (const uint8_t*)scanRange(p, end, "\x1B\x4C\x75\x61", "xxxx"))) {
            hits.push_back((void*)p);
            p += 1;
        }
    }
    return hits;
}

// от найденной константы откатываемся назад до пролога функции
static uint8_t* walkBackToPrologue(uint8_t* hit, uint8_t* begin)
{
    uint8_t* p = hit;
    while (p > begin + 4) {
        if (p[-1] == 0xCC || p[-1] == 0xC3) return p;   // int3 / ret — граница
        --p;
    }
    return hit;
}

static uintptr_t rvaFromIni(const char* key)
{
    FILE* f = nullptr;
    if (_wfopen_s(&f, (g_dir + L"\\offsets.ini").c_str(), L"r") != 0 || !f) return 0;

    char line[256];
    uintptr_t result = 0;
    while (fgets(line, sizeof(line), f)) {
        char name[128]; unsigned long long value = 0;
        if (sscanf_s(line, "%127[^=]=%llx", name, 128, &value) == 2) {
            if (_stricmp(name, key) == 0) { result = (uintptr_t)value; break; }
        }
    }
    fclose(f);
    return result;
}

// ───────────────────────── хук загрузки ─────────────────────────
static int __fastcall hook_load(lua_State* L, const char* chunk, const char* data, size_t size, int env)
{
    g_L = L;
    return o_load(L, chunk, data, size, env);
}

// ───────────────────────── исполнение ─────────────────────────
static void suspendOthers(std::vector<HANDLE>& out)
{
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snap == INVALID_HANDLE_VALUE) return;
    THREADENTRY32 te{ sizeof(te) };
    const DWORD pid = GetCurrentProcessId(), self = GetCurrentThreadId();

    if (Thread32First(snap, &te)) {
        do {
            if (te.th32OwnerProcessID == pid && te.th32ThreadID != self) {
                HANDLE t = OpenThread(THREAD_SUSPEND_RESUME, FALSE, te.th32ThreadID);
                if (t) { SuspendThread(t); out.push_back(t); }
            }
        } while (Thread32Next(snap, &te));
    }
    CloseHandle(snap);
}

static void runSource(const char* source, const char* chunk)
{
    if (!g_L || !g_compile || !g_pcall || !g_settop) { logf("[-] not ready"); return; }

    size_t bytecodeSize = 0;
    char* bytecode = g_compile(source, strlen(source), nullptr, &bytecodeSize);
    if (!bytecode) { logf("[-] compile failed: %s", chunk); return; }

    std::vector<HANDLE> threads;
    suspendOthers(threads);

    const int loaded = o_load(g_L, chunk, bytecode, bytecodeSize, 0);
    if (loaded == 0) {
        const int status = g_pcall(g_L, 0, 0, 0);
        if (status != 0) logf("[-] runtime error in %s (status %d)", chunk, status);
        else logf("[+] ran %s", chunk);
    } else {
        logf("[-] load failed: %s (%d)", chunk, loaded);
    }
    g_settop(g_L, 0);

    for (HANDLE t : threads) { ResumeThread(t); CloseHandle(t); }
}

static int g_load_hooked_call(const char* bc, size_t size, const char* chunk)
{
    return o_load(g_L, chunk, bc, size, 0);
}

static void runAllScripts()
{
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW((g_scripts + L"\\*.lua").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) { logf("[-] no scripts in %ls", g_scripts.c_str()); return; }

    do {
        const std::wstring path = g_scripts + L"\\" + fd.cFileName;
        FILE* f = nullptr;
        if (_wfopen_s(&f, path.c_str(), L"rb") != 0 || !f) continue;
        std::string source;
        char buf[4096]; size_t got;
        while ((got = fread(buf, 1, sizeof(buf), f)) > 0) source.append(buf, got);
        fclose(f);

        char chunk[256];
        WideCharToMultiByte(CP_UTF8, 0, fd.cFileName, -1, chunk, sizeof(chunk), nullptr, nullptr);
        runSource(source.c_str(), chunk);
    } while (FindNextFileW(h, &fd));

    FindClose(h);
}

static DWORD WINAPI hotkeyThread(LPVOID)
{
    if (!RegisterHotKey(nullptr, 1, MOD_CONTROL | MOD_ALT, 'E')) {
        logf("[-] RegisterHotKey failed: %lu", GetLastError());
        return 0;
    }
    logf("[+] Ctrl+Alt+E armed");
    MSG msg;
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        if (msg.message == WM_HOTKEY) runAllScripts();
    }
    return 0;
}

static DWORD WINAPI bootstrap(LPVOID)
{
    initPaths();
    logf("[*] payload attached");

    g_base = (uintptr_t)GetModuleHandleW(nullptr);
    auto ranges = textRanges();
    if (ranges.empty()) { logf("[-] no .text"); return 0; }

    const uintptr_t rvaLoad = rvaFromIni("luau_load");
    const uintptr_t rvaCompile = rvaFromIni("luau_compile");
    const uintptr_t rvaPcall = rvaFromIni("lua_pcall");
    const uintptr_t rvaSettop = rvaFromIni("lua_settop");

    if (rvaLoad && rvaCompile && rvaPcall && rvaSettop) {
        o_load = (luau_load_t)(g_base + rvaLoad);
        g_compile = (luau_compile_t)(g_base + rvaCompile);
        g_pcall = (lua_pcall_t)(g_base + rvaPcall);
        g_settop = (lua_settop_t)(g_base + rvaSettop);
    } else {
        auto hits = findBytecodeMagic();
        logf("[*] bytecode-magic candidates: %zu", hits.size());
        for (void* h : hits) {
            auto [begin, end] = ranges[0];
            logf("    rva 0x%llX", (unsigned long long)((uintptr_t)walkBackToPrologue((uint8_t*)h, begin) - g_base));
        }
        logf("[-] fill %ls\\offsets.ini and re-inject", g_dir.c_str());
        return 0;
    }

    if (MH_Initialize() != MH_OK) { logf("[-] MH_Initialize"); return 0; }
    if (MH_CreateHook(o_load, &hook_load, (void**)&o_load) != MH_OK ||
        MH_EnableHook(o_load) != MH_OK) {
        logf("[-] hook failed");
        return 0;
    }
    logf("[+] hooked luau_load");

    CreateThread(nullptr, 0, hotkeyThread, nullptr, 0, nullptr);
    return 0;
}

BOOL APIENTRY DllMain(HMODULE module, DWORD reason, LPVOID)
{
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(module);
        CreateThread(nullptr, 0, bootstrap, nullptr, 0, nullptr);
    }
    return TRUE;
}
