#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <Windows.h>
#include <cstdio>
#include <cwchar>
#include <cstdarg>
#include <string>
#include <vector>
#include <bcrypt.h>
#include "CryEngineAbi.h"

// Editor.exe's manifest supplies the activation context used by these 2011 DLLs.
#pragma comment(linker, "/manifestdependency:\"type='win32' name='Microsoft.VC90.CRT' version='9.0.21022.8' processorArchitecture='amd64' publicKeyToken='1fc8b3b9a1e18e3b'\"")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "bcrypt.lib")

static HANDLE launcherLog = INVALID_HANDLE_VALUE;
alignas(8) static volatile LONG64 movieTraversalGuardHits = 0;
static bool OpenLauncherLog(const std::wstring& path) {
    // This process owns writing. Readers may open the log; other writers and
    // delete/rename access are excluded while the launcher holds this handle.
    launcherLog = CreateFileW(path.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr,
                              CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    return launcherLog != INVALID_HANDLE_VALUE;
}
static void Log(const wchar_t* format, ...) {
    wchar_t message[4096];
    va_list args; va_start(args, format);
    _vsnwprintf_s(message, _countof(message), _TRUNCATE, format, args);
    va_end(args);
    SYSTEMTIME now{}; GetSystemTime(&now);
    wchar_t line[4608];
    swprintf_s(line, L"[%04u-%02u-%02uT%02u:%02u:%02u.%03uZ] %ls\r\n",
               now.wYear, now.wMonth, now.wDay, now.wHour, now.wMinute,
               now.wSecond, now.wMilliseconds, message);
    char utf8[18432];
    int count = WideCharToMultiByte(CP_UTF8, 0, line, -1, utf8, sizeof(utf8), nullptr, nullptr);
    DWORD written = 0;
    if (count > 0 && launcherLog != INVALID_HANDLE_VALUE) {
        WriteFile(launcherLog, utf8, static_cast<DWORD>(count - 1), &written, nullptr);
        FlushFileBuffers(launcherLog);
    }
    // Mirror the same timestamped line to the console, including early failures
    // where the destination log cannot be opened.
    HANDLE console = GetStdHandle(STD_OUTPUT_HANDLE);
    if (count > 0 && console && console != INVALID_HANDLE_VALUE)
        WriteFile(console, utf8, static_cast<DWORD>(count - 1), &written, nullptr);
}
static void Fail(const wchar_t* stage) {
    DWORD error = GetLastError();
    Log(L"%ls failed (Windows error %lu).", stage, error);
}
static bool Narrow(const std::wstring& text, char* out, int capacity) {
    BOOL replaced = FALSE;
    int n = WideCharToMultiByte(CP_ACP, WC_NO_BEST_FIT_CHARS, text.c_str(), -1,
                               out, capacity, nullptr, &replaced);
    return n > 0 && !replaced;
}
static bool IsPe64(const std::wstring& path) {
    HANDLE file = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                              OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    IMAGE_DOS_HEADER dos{}; DWORD got = 0;
    bool ok = ReadFile(file, &dos, sizeof(dos), &got, nullptr) && got == sizeof(dos)
              && dos.e_magic == IMAGE_DOS_SIGNATURE && dos.e_lfanew > 0;
    IMAGE_NT_HEADERS64 nt{};
    if (ok) {
        LARGE_INTEGER pos{}; pos.QuadPart = dos.e_lfanew;
        ok = SetFilePointerEx(file, pos, nullptr, FILE_BEGIN) &&
             ReadFile(file, &nt, sizeof(nt), &got, nullptr) && got == sizeof(nt) &&
             nt.Signature == IMAGE_NT_SIGNATURE && nt.FileHeader.Machine == IMAGE_FILE_MACHINE_AMD64 &&
             nt.OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC;
    }
    CloseHandle(file); return ok;
}
static bool MatchesBuild(const std::wstring& path, const wchar_t* expectedHash) {
    HANDLE file = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                              OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER size{};
    bool valid = GetFileSizeEx(file, &size) && size.QuadPart > 0 && size.QuadPart < 32 * 1024 * 1024;
    std::vector<UCHAR> bytes(valid ? static_cast<size_t>(size.QuadPart) : 0);
    DWORD received = 0;
    valid = valid && ReadFile(file, bytes.data(), static_cast<DWORD>(bytes.size()), &received, nullptr)
                  && received == bytes.size();
    CloseHandle(file);
    if (!valid) return false;
    BCRYPT_ALG_HANDLE algorithm = nullptr;
    if (BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM, nullptr, 0) < 0) return false;
    UCHAR digest[32]{};
    NTSTATUS status = BCryptHash(algorithm, nullptr, 0, bytes.data(), received, digest, sizeof(digest));
    BCryptCloseAlgorithmProvider(algorithm, 0);
    if (status < 0) return false;
    const wchar_t* digits = L"0123456789abcdef";
    std::wstring hash;
    for (UCHAR value : digest) { hash += digits[value >> 4]; hash += digits[value & 15]; }
    return hash == expectedHash;
}
static bool ApplyLevelLoadingCompatibility(HMODULE module, const std::wstring& path) {
    struct Patch {
        size_t rva;
        UCHAR before[6];
        UCHAR after[6];
        size_t size;
    };
    // Verified branches surrounding explicit small-address fault instructions in
    // CLevelSystem::PrepareNextLevel / LoadLevel in this exact June 2011 build.
    static const Patch patches[] = {
        {0xAF21, {0x0F,0x84,0xB1,0,0,0}, {0xE9,0xB2,0,0,0,0x90}, 6},
        {0xB400, {0x74,0x0F}, {0xEB,0x0F}, 2},
        {0xBB4A, {0x74,0x0F}, {0xEB,0x0F}, 2},
        {0xBC7C, {0x74,0x0A}, {0xEB,0x0A}, 2},
        {0xBC8A, {0x7E,0x44}, {0xEB,0x44}, 2},
        {0xBDE0, {0x74,0x0A}, {0xEB,0x0A}, 2},
        {0xBFD5, {0x74,0x0A}, {0xEB,0x0A}, 2},
    };
    if (!MatchesBuild(path, L"edecb754b78afff731f3e597077363ebb1040ae21da7e497c71204b9c7548f1d")) {
        Log(L"CryAction level compatibility: unsupported SHA-256; launch stopped."); return false;
    }
    auto base = reinterpret_cast<UCHAR*>(module);
    // Verify every site before changing any code.
    for (const auto& patch : patches) {
        if (std::memcmp(base + patch.rva, patch.before, patch.size) != 0) {
            Log(L"CryAction level compatibility: unexpected bytes at RVA 0x%zX; launch stopped.", patch.rva);
            return false;
        }
    }
    const size_t start = patches[0].rva;
    const size_t size = patches[_countof(patches)-1].rva + patches[_countof(patches)-1].size - start;
    DWORD protection = 0;
    if (!VirtualProtect(base + start, size, PAGE_EXECUTE_READWRITE, &protection)) {
        Fail(L"Prepare CryAction level compatibility"); return false;
    }
    for (const auto& patch : patches) std::memcpy(base + patch.rva, patch.after, patch.size);
    DWORD ignored = 0;
    bool restored = VirtualProtect(base + start, size, protection, &ignored) != FALSE;
    bool flushed = FlushInstructionCache(GetCurrentProcess(), base + start, size) != FALSE;
    if (!restored || !flushed) { Fail(L"Finalize CryAction level compatibility"); return false; }
    Log(L"CryAction level compatibility: applied 7 verified in-memory branch fixes; on-disk DLL unchanged.");
    return true;
}
static bool ApplyMovieTraversalCompatibility(HMODULE module, const std::wstring& path) {
    if (!MatchesBuild(path, L"44ea5d6cc9bdc14038e52f552e1cc4b37e2bd8b55655d431693111849112ce63")) {
        Log(L"CryMovie traversal compatibility: unsupported SHA-256; launch stopped."); return false;
    }
    auto base = reinterpret_cast<UCHAR*>(module);
    auto site = base + 0xF250;
    const UCHAR expected[] = {0x48,0x8B,0x0B,0x48,0x8B,0x01};
    if (std::memcmp(site, expected, sizeof(expected)) != 0) {
        Log(L"CryMovie traversal compatibility: unexpected bytes at RVA 0xF250."); return false;
    }
    SYSTEM_INFO info{}; GetSystemInfo(&info);
    const auto step = static_cast<std::uintptr_t>(info.dwAllocationGranularity);
    const auto image = reinterpret_cast<std::uintptr_t>(base);
    UCHAR* code = nullptr;
    // Keep the branch within rel32 reach. The generated code has no calls and
    // changes no stack/nonvolatile registers, so it needs no new unwind frame.
    for (std::uintptr_t delta = 0x100000; delta < 0x70000000; delta += step) {
        auto candidate = (image + delta) & ~(step - 1);
        code = static_cast<UCHAR*>(VirtualAlloc(reinterpret_cast<void*>(candidate), 4096,
                                                MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
        if (code) break;
    }
    if (!code) { Fail(L"Allocate CryMovie traversal guard"); return false; }
    std::vector<UCHAR> bytes = {
        0x4D,0x8B,0x56,0x50,  // mov r10,[r14+50h] : live vector begin
        0x49,0x3B,0xDA,       // cmp rbx,r10
        0x72,0,               // jb done
        0x4D,0x8B,0x5E,0x58,  // mov r11,[r14+58h] : live vector end
        0x49,0x3B,0xDB,       // cmp rbx,r11
        0x73,0,               // jae done (also handles shrink/erase)
        0x48,0x8B,0x0B,       // original mov rcx,[rbx]
        0x48,0x8B,0x01,       // original mov rax,[rcx]
    };
    auto jump = [&](UCHAR* destination) {
        bytes.push_back(0xE9);
        auto displacement = static_cast<std::int32_t>(destination - (code + bytes.size() + 4));
        auto first = reinterpret_cast<const UCHAR*>(&displacement);
        bytes.insert(bytes.end(), first, first + 4);
    };
    jump(base + 0xF256); // original virtual call remains at its original address
    const size_t done = bytes.size();
    bytes[8] = static_cast<UCHAR>(done - 9);
    bytes[17] = static_cast<UCHAR>(done - 18);
    bytes.push_back(0x48); bytes.push_back(0xB8); // mov rax,&guardHits
    auto counter = reinterpret_cast<std::uintptr_t>(&movieTraversalGuardHits);
    auto counterBytes = reinterpret_cast<const UCHAR*>(&counter);
    bytes.insert(bytes.end(), counterBytes, counterBytes + 8);
    const UCHAR increment[] = {0xF0,0x48,0xFF,0x00}; // lock inc qword ptr [rax]
    bytes.insert(bytes.end(), increment, increment + sizeof(increment));
    jump(base + 0xF2FA); // normal loop completion and cleanup
    std::memcpy(code, bytes.data(), bytes.size());
    DWORD protection = 0;
    if (!VirtualProtect(code, 4096, PAGE_EXECUTE_READ, &protection) ||
        !FlushInstructionCache(GetCurrentProcess(), code, bytes.size())) {
        Fail(L"Finalize CryMovie traversal guard"); VirtualFree(code, 0, MEM_RELEASE); return false;
    }
    UCHAR branch[6] = {0xE9,0,0,0,0,0x90};
    auto displacement = static_cast<std::int32_t>(code - (site + 5));
    std::memcpy(branch + 1, &displacement, sizeof(displacement));
    if (!VirtualProtect(site, sizeof(branch), PAGE_EXECUTE_READWRITE, &protection)) {
        Fail(L"Prepare CryMovie traversal branch"); VirtualFree(code, 0, MEM_RELEASE); return false;
    }
    std::memcpy(site, branch, sizeof(branch));
    DWORD ignored = 0;
    bool restored = VirtualProtect(site, sizeof(branch), protection, &ignored) != FALSE;
    bool flushed = FlushInstructionCache(GetCurrentProcess(), site, sizeof(branch)) != FALSE;
    if (!restored || !flushed) { Fail(L"Finalize CryMovie traversal branch"); return false; }
    Log(L"CryMovie traversal compatibility: live vector bounds guard installed; on-disk DLL unchanged.");
    return true;
}
static int RunGameLoop(const cry2::GameRefStorage& gameReference, cry2::ISystem* system) {
    // Use the real game frame update. The SDK startup wrappers contain extra
    // multiplayer-only engine teardown (Update) and a data-address call (Run).
    // Neither wrapper is needed to update the game's framework/network normally.
    if (auto console = system->GetIConsole()) console->ExecuteString("exec autoexec.cfg");
    // Resource 105 supplies the cursor image; the engine's mouse/UI system owns
    // its visibility. Do not add a host ShowCursor count that survives cutscenes.
    bool focusInitialized = false;
    bool previousFocus = false;
    LONG64 reportedGuardHits = 0;
    MSG message{};
    for (;;) {
        while (PeekMessageW(&message, nullptr, 0, 0, PM_REMOVE)) {
            if (message.message == WM_QUIT) return 0;
            TranslateMessage(&message);
            DispatchMessageW(&message);
        }
        DWORD foregroundProcess = 0;
        GetWindowThreadProcessId(GetForegroundWindow(), &foregroundProcess);
        bool focused = foregroundProcess == GetCurrentProcessId();
        if (focusInitialized && focused != previousFocus) {
            void* dispatcher = cry2::Slot<void*(*)(cry2::ISystem*)>(system, 63)(system);
            if (dispatcher) {
                // Same focus system event and vtable dispatch used by startup Update.
                cry2::Slot<void(*)(void*, int, std::uintptr_t, std::uintptr_t)>
                    (dispatcher, 3)(dispatcher, 10, focused ? 1 : 0, 0);
            }
        }
        previousFocus = focused;
        focusInitialized = true;
        auto activeGame = gameReference.Get();
        if (!activeGame || !activeGame->Update(focused, 0)) return 0;
        LONG64 hits = InterlockedCompareExchange64(&movieTraversalGuardHits, 0, 0);
        if (hits != reportedGuardHits && (reportedGuardHits == 0 || hits - reportedGuardHits >= 128)) {
            Log(L"CryMovie traversal guard stopped an invalidated iterator; total=%lld.", hits);
            reportedGuardHits = hits;
        }
    }
}
int wmain() {
    struct LogCloser {
        ~LogCloser() { if (launcherLog != INVALID_HANDLE_VALUE) CloseHandle(launcherLog); }
    } logCloser;
    wchar_t executable[32768];
    DWORD executableLength = GetModuleFileNameW(nullptr, executable, 32768);
    if (!executableLength || executableLength >= 32768) { Fail(L"Resolve launcher path"); return 2; }
    std::wstring bin(executable, executableLength);
    const auto executableSplit = bin.find_last_of(L"\\/");
    if (executableSplit == std::wstring::npos) { Log(L"Launcher path has no directory."); return 2; }
    bin.resize(executableSplit);
    // Use the original command-line tail, rather than rebuilding it from argv:
    // rebuilding would lose the caller's quoting and spacing. The first token
    // (the executable name) follows Windows' special executable-token rules.
    const wchar_t* commandTail = GetCommandLineW();
    bool inQuotes = false;
    while (*commandTail) {
        if (*commandTail == L'"') inQuotes = !inQuotes;
        else if (!inQuotes && (*commandTail == L' ' || *commandTail == L'\t')) break;
        ++commandTail;
    }
    while (*commandTail == L' ' || *commandTail == L'\t') ++commandTail;
    const std::wstring engineArgs(commandTail);
    wchar_t absolute[32768];
    DWORD n = GetFullPathNameW(bin.c_str(), 32768, absolute, nullptr);
    if (!n || n >= 32768) { Fail(L"Resolve Bin64"); return 2; }
    bin = absolute;
    while (bin.size() > 3 && (bin.back() == L'\\' || bin.back() == L'/')) bin.pop_back();
    const auto split = bin.find_last_of(L"\\/");
    if (split == std::wstring::npos) { Log(L"Bin64 path has no parent directory."); return 2; }
    std::wstring root = bin.substr(0, split);
    if (!OpenLauncherLog(root + L"\\Launcher.log")) { Fail(L"Create Launcher.log"); return 4; }
    Log(L"Launcher started.");
    DWORD contentAttributes = GetFileAttributesW((root + L"\\gamecrysis2").c_str());
    if (contentAttributes == INVALID_FILE_ATTRIBUTES || !(contentAttributes & FILE_ATTRIBUTE_DIRECTORY)) {
        Log(L"Expected gamecrysis2 beside Bin64: %ls\\gamecrysis2", root.c_str());
        return 3;
    }
    if (!SetCurrentDirectoryW(root.c_str())) { Fail(L"Set game-root current directory"); return 4; }
    Log(L"Bin64: %ls", bin.c_str());
    Log(L"Game root / current directory: %ls", root.c_str());
    bool valid = true;
    for (const wchar_t* dll : {L"CrySystem.dll", L"CryAction.dll", L"CryGameCrysis2.dll"}) {
        bool ok = IsPe64(bin + L"\\" + dll);
        Log(L"%ls: %ls", dll, ok ? L"PE32+ AMD64" : L"missing or invalid");
        valid = valid && ok;
    }
    Log(L"SSystemInitParams: size=0x%zX, pSystem=0x%zX, log=0x%zX",
                sizeof(cry2::SSystemInitParams), offsetof(cry2::SSystemInitParams, pSystem),
                offsetof(cry2::SSystemInitParams, sLogFileName));
    if (!valid) return 3;
    HCURSOR defaultCursor = LoadCursorW(GetModuleHandleW(nullptr), MAKEINTRESOURCEW(105));
    if (!defaultCursor) { Fail(L"Load default cursor resource 105"); return 4; }
    Log(L"Default cursor resource 105: loaded.");
    cry2::SSystemInitParams params;
    params.hInstance = GetModuleHandleW(nullptr);
    params.sLogFileName = "Game.log";
    if (!Narrow(engineArgs, params.szSystemCmdLine, sizeof(params.szSystemCmdLine)) ||
        !Narrow(bin, params.szBinariesDir, sizeof(params.szBinariesDir))) {
        Log(L"Arguments or Bin64 path exceed the engine's ANSI buffers or contain unrepresentable characters."); return 4;
    }
    if (!SetDllDirectoryW(bin.c_str())) {
        Fail(L"Set engine directories"); return 4;
    }
    // System first: initializes module globals and allocator before game factory use.
    HMODULE systemDll = LoadLibraryW((bin + L"\\CrySystem.dll").c_str());
    if (!systemDll) { Fail(L"Load CrySystem"); return 5; }
    auto createSystem = reinterpret_cast<cry2::CreateSystemInterfaceFn>(
        GetProcAddress(systemDll, "CreateSystemInterface"));
    if (!createSystem) { Fail(L"Resolve CreateSystemInterface"); return 5; }
    Log(L"Calling CreateSystemInterface...");
    params.pSystem = createSystem(params);
    if (!params.pSystem) { Log(L"System initialization failed. See engine log."); return 6; }
    const std::wstring actionPath = bin + L"\\CryAction.dll";
    HMODULE actionDll = LoadLibraryW(actionPath.c_str());
    if (!actionDll) { Fail(L"Load CryAction"); params.pSystem->Release(); return 7; }
    if (!ApplyLevelLoadingCompatibility(actionDll, actionPath)) {
        params.pSystem->Release(); return 7;
    }
    const std::wstring moviePath = bin + L"\\CryMovie.dll";
    HMODULE movieDll = LoadLibraryW(moviePath.c_str());
    if (!movieDll) { Fail(L"Load CryMovie"); params.pSystem->Release(); return 7; }
    if (!ApplyMovieTraversalCompatibility(movieDll, moviePath)) {
        params.pSystem->Release(); return 7;
    }
    HMODULE gameDll = LoadLibraryW((bin + L"\\CryGameCrysis2.dll").c_str());
    if (!gameDll) { Fail(L"Load CryGameCrysis2"); params.pSystem->Release(); return 7; }
    auto createStartup = reinterpret_cast<cry2::CreateGameStartup2Fn>(
        GetProcAddress(gameDll, "CreateGameStartup2"));
    if (!createStartup) { Fail(L"Resolve CreateGameStartup2"); params.pSystem->Release(); return 7; }
    cry2::IGameStartup* startup = createStartup();
    if (!startup) { Log(L"CreateGameStartup2 returned null."); params.pSystem->Release(); return 8; }
    Log(L"Calling IGameStartup::Init...");
    cry2::GameRefStorage liveGame{};
    cry2::IGame* game = startup->Init(params, &liveGame);
    if (!game) {
        Log(L"Game initialization failed. See Game.log.");
        startup->Shutdown(); return 9;
    }
    Log(L"Initialization succeeded; entering launcher message loop / IGame::Update.");
    int result = RunGameLoop(liveGame, params.pSystem);
    Log(L"Game loop returned %d; shutting down.", result);
    // Shutdown destroys the game and shuts down its framework/system. Do not also
    // Release params.pSystem or delete engine-owned objects on this success path.
    startup->Shutdown();
    Log(L"IGameStartup::Shutdown returned.");
    Log(L"Launcher exiting with code %d.", result);
    // Keep engine modules loaded through process exit (CRT/global destructors).
    return result;
}
