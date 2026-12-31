// injector.exe <имя_процесса> <путь_к_payload.dll>
#include <windows.h>
#include <tlhelp32.h>
#include <string>
#include <cstdio>

static DWORD findPid(const wchar_t* name)
{
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;

    PROCESSENTRY32W pe{ sizeof(pe) };
    DWORD pid = 0;
    if (Process32FirstW(snap, &pe)) {
        do {
            if (_wcsicmp(pe.szExeFile, name) == 0) {
                pid = pe.th32ProcessID;
                break;
            }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return pid;
}

static bool isWow64(HANDLE proc)
{
    BOOL wow = FALSE;
    return IsWow64Process(proc, &wow) && wow == TRUE;
}

int wmain(int argc, wchar_t** argv)
{
    if (argc < 3) {
        wprintf(L"usage: injector.exe <process> <payload.dll>\n");
        return 1;
    }

    const DWORD pid = findPid(argv[1]);
    if (!pid) {
        wprintf(L"[-] process '%s' not found\n", argv[1]);
        return 1;
    }

    HANDLE proc = OpenProcess(PROCESS_ALL_ACCESS, FALSE, pid);
    if (!proc) {
        wprintf(L"[-] OpenProcess failed: %lu (run as admin)\n", GetLastError());
        return 1;
    }

    if (isWow64(proc)) {
        wprintf(L"[-] target is 32-bit, build the injector as x86\n");
        CloseHandle(proc);
        return 1;
    }

    wchar_t full[MAX_PATH] = {};
    if (GetFullPathNameW(argv[2], MAX_PATH, full, nullptr) == 0) {
        wprintf(L"[-] GetFullPathNameW failed: %lu\n", GetLastError());
        CloseHandle(proc);
        return 1;
    }

    const SIZE_T bytes = (wcslen(full) + 1) * sizeof(wchar_t);
    LPVOID remote = VirtualAllocEx(proc, nullptr, bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!remote) {
        wprintf(L"[-] VirtualAllocEx failed: %lu\n", GetLastError());
        CloseHandle(proc);
        return 1;
    }

    if (!WriteProcessMemory(proc, remote, full, bytes, nullptr)) {
        wprintf(L"[-] WriteProcessMemory failed: %lu\n", GetLastError());
        VirtualFreeEx(proc, remote, 0, MEM_RELEASE);
        CloseHandle(proc);
        return 1;
    }

    HMODULE kernel32 = GetModuleHandleW(L"kernel32.dll");
    auto loadLibrary = reinterpret_cast<LPTHREAD_START_ROUTINE>(
        kernel32 ? GetProcAddress(kernel32, "LoadLibraryW") : nullptr);

    if (!loadLibrary) {
        wprintf(L"[-] GetProcAddress(LoadLibraryW) failed\n");
        VirtualFreeEx(proc, remote, 0, MEM_RELEASE);
        CloseHandle(proc);
        return 1;
    }

    HANDLE thread = CreateRemoteThread(proc, nullptr, 0, loadLibrary, remote, 0, nullptr);
    if (!thread) {
        wprintf(L"[-] CreateRemoteThread failed: %lu\n", GetLastError());
        VirtualFreeEx(proc, remote, 0, MEM_RELEASE);
        CloseHandle(proc);
        return 1;
    }

    const DWORD waitRes = WaitForSingleObject(thread, 15000);
    DWORD exitCode = 0;
    const BOOL gotExit = GetExitCodeThread(thread, &exitCode);

    if (waitRes == WAIT_OBJECT_0 && gotExit && exitCode != 0) {
        wprintf(L"[+] injected, LoadLibraryW status/code: 0x%lX\n", exitCode);
    } else if (waitRes == WAIT_TIMEOUT) {
        wprintf(L"[-] CreateRemoteThread timed out\n");
    } else {
        wprintf(L"[-] LoadLibraryW in target returned 0, check the log\n");
    }

    CloseHandle(thread);
    VirtualFreeEx(proc, remote, 0, MEM_RELEASE);
    CloseHandle(proc);
    return (waitRes == WAIT_OBJECT_0 && gotExit && exitCode != 0) ? 0 : 1;
}
