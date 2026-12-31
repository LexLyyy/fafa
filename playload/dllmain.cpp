#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <MinHook.h>
#include <cstdint>
#include <cstdio>
#include <cstdarg>
#include <string>
#include <vector>
#include <mutex>
#include <atomic>

struct lua_State;

using luau_load_t    = int  (*)(lua_State*, const char*, const char*, size_t, int);
using luau_compile_t = char* (*)(const char*, size_t, void*, size_t*);
using lua_pcall_t    = int  (*)(lua_State*, int, int, int);
using lua_settop_t   = void (*)(lua_State*, int);

static uintptr_t      g_base = 0;
static std::atomic<lua_State*> g_L{ nullptr };
static std::atomic<bool>       g_runRequested{ false };
static std::mutex              g_luaMutex;

static void*          g_targetLoad = nullptr;
static luau_load_t    o_load = nullptr;
static luau_compile_t g_compile = nullptr;
static lua_pcall_t    g_pcall = nullptr;
static lua_settop_t   g_settop = nullptr;

static std::wstring   g_dir;
static std::wstring   g_scripts;
static std::wstring   g_log;

static void logf(const char* fmt, ...)
{
    if (g_log.empty()) return;
    FILE* f = nullptr;
    if (_wfopen_s(&f, g_log.c_str(), L"a") != 0 || !f) return;
    va_list ap;
    va_start(ap, fmt);
    vfprintf(f, fmt, ap);
    va_end(ap);
    fputc('\n', f);
    fclose(f);
}

static void initPaths()
{
    wchar_t buf[MAX_PATH] = {};
    if (GetEnvironmentVariableW(L"LOCALAPPDATA", buf, MAX_PATH) == 0) return;
    g_dir = std::wstring(buf) + L"\\vortex-injector";
    CreateDirectoryW(g_dir.c_str(), nullptr);
    g_scripts = g_dir + L"\\scripts";
    CreateDirectoryW(g_scripts.c_str(), nullptr);
    g_log = g_dir + L"\\payload.log";
}

static std::vector<std::pair<uint8_t*, uint8_t*>> textRanges()
{
    std::vector<std::pair<uint8_t*, uint8_t*>> out;
    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(g_base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return out;
    auto* nt = reinterpret_cast<IMAGE_NT_HEADERS*>(g_base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return out;

    auto* sec = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i, ++sec) {
        if (sec->Characteristics & IMAGE_SCN_MEM_EXECUTE) {
            out.emplace_back(
                reinterpret_cast<uint8_t*>(g_base + sec->VirtualAddress),
                reinterpret_cast<uint8_t*>(g_base + sec->VirtualAddress + sec->Misc.VirtualSize)
            );
        }
    }
    return out;
}

static uintptr_t rvaFromIni(const char* key)
{
    FILE* f = nullptr;
    if (_wfopen_s(&f, (g_dir + L"\\offsets.ini").c_str(), L"r") != 0 || !f) return 0;

    char line[256];
    uintptr_t result = 0;
    while (fgets(line, sizeof(line), f)) {
        char name[128] = {};
        unsigned long long value = 0;
        if (sscanf_s(line, "%127[^=]=%llx", name, static_cast<unsigned>(sizeof(name)), &value) == 2) {
            if (_stricmp(name, key) == 0) {
                result = static_cast<uintptr_t>(value);
                break;
            }
        }
    }
    fclose(f);
    return result;
}

static void runSourceOnCurrentState(lua_State* L, const char* source, const char* chunk)
{
    if (!L || !g_compile || !o_load || !g_pcall || !g_settop) return;

    size_t bytecodeSize = 0;
    char* bytecode = g_compile(source, strlen(source), nullptr, &bytecodeSize);
    if (!bytecode || bytecodeSize == 0) {
        logf("[-] compile failed: %s", chunk);
        return;
    }

    const int loaded = o_load(L, chunk, bytecode, bytecodeSize, 0);
    if (loaded == 0) {
        const int status = g_pcall(L, 0, 0, 0);
        if (status != 0) logf("[-] runtime error in %s (status %d)", chunk, status);
        else logf("[+] ran %s", chunk);
    } else {
        logf("[-] load failed: %s (%d)", chunk, loaded);
    }
    g_settop(L, 0);
}

static void runAllScriptsOnState(lua_State* L)
{
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW((g_scripts + L"\\*.lua").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) {
        logf("[-] no scripts in %ls", g_scripts.c_str());
        return;
    }

    do {
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
        const std::wstring path = g_scripts + L"\\" + fd.cFileName;
        FILE* f = nullptr;
        if (_wfopen_s(&f, path.c_str(), L"rb") != 0 || !f) continue;

        std::string source;
        char buf[4096];
        size_t got = 0;
        while ((got = fread(buf, 1, sizeof(buf), f)) > 0) source.append(buf, got);
        fclose(f);

        char chunk[256] = {};
        WideCharToMultiByte(CP_UTF8, 0, fd.cFileName, -1, chunk, sizeof(chunk), nullptr, nullptr);
        runSourceOnCurrentState(L, source.c_str(), chunk);
    } while (FindNextFileW(h, &fd));

    FindClose(h);
}

static int __fastcall hook_load(lua_State* L, const char* chunk, const char* data, size_t size, int env)
{
    g_L.store(L, std::memory_order_release);

    if (g_runRequested.exchange(false, std::memory_order_acq_rel)) {
        std::lock_guard<std::mutex> lock(g_luaMutex);
        runAllScriptsOnState(L);
    }

    return o_load(L, chunk, data, size, env);
}

static DWORD WINAPI hotkeyThread(LPVOID)
{
    if (!RegisterHotKey(nullptr, 1, MOD_CONTROL | MOD_ALT, 'E')) {
        logf("[-] RegisterHotKey failed: %lu", GetLastError());
        return 0;
    }
    logf("[+] Ctrl+Alt+E armed");

    MSG msg{};
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        if (msg.message == WM_HOTKEY) {
            g_runRequested.store(true, std::memory_order_release);
            logf("[*] script execution queued for next luau_load tick");
        }
    }
    return 0;
}

static DWORD WINAPI bootstrap(LPVOID)
{
    initPaths();
    logf("[*] payload attached");

    g_base = reinterpret_cast<uintptr_t>(GetModuleHandleW(nullptr));
    if (textRanges().empty()) {
        logf("[-] no executable sections");
        return 0;
    }

    const uintptr_t rvaLoad    = rvaFromIni("luau_load");
    const uintptr_t rvaCompile = rvaFromIni("luau_compile");
    const uintptr_t rvaPcall   = rvaFromIni("lua_pcall");
    const uintptr_t rvaSettop  = rvaFromIni("lua_settop");

    if (!rvaLoad || !rvaCompile || !rvaPcall || !rvaSettop) {
        logf("[-] fill %ls\\offsets.ini and re-inject", g_dir.c_str());
        return 0;
    }

    g_targetLoad = reinterpret_cast<void*>(g_base + rvaLoad);
    g_compile    = reinterpret_cast<luau_compile_t>(g_base + rvaCompile);
    g_pcall      = reinterpret_cast<lua_pcall_t>(g_base + rvaPcall);
    g_settop     = reinterpret_cast<lua_settop_t>(g_base + rvaSettop);

    if (MH_Initialize() != MH_OK) {
        logf("[-] MH_Initialize failed");
        return 0;
    }
    if (MH_CreateHook(g_targetLoad, &hook_load, reinterpret_cast<void**>(&o_load)) != MH_OK ||
        MH_EnableHook(g_targetLoad) != MH_OK) {
        logf("[-] MH_CreateHook/Enable failed");
        return 0;
    }
    logf("[+] hooked luau_load");

    HANDLE ht = CreateThread(nullptr, 0, hotkeyThread, nullptr, 0, nullptr);
    if (ht) CloseHandle(ht);
    return 0;
}

BOOL APIENTRY DllMain(HMODULE module, DWORD reason, LPVOID)
{
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(module);
        HANDLE bt = CreateThread(nullptr, 0, bootstrap, nullptr, 0, nullptr);
        if (bt) CloseHandle(bt);
    }
    return TRUE;
}
