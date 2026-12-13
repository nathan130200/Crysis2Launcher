#pragma once
#include <cstddef>
#include <cstdint>
#include <cstring>

// Recovered for the exact June 2011 x64 binaries identified in outputs/evidence/manifest.json.
// These are views of engine-owned objects, NOT replacement C++ implementations.
// Unknown virtual slots are deliberately not declared as fake virtual methods.
namespace cry2 {
struct ISystem;
struct IGame;
struct IGameFramework;
struct IConsole {
    void ExecuteString(const char* command, bool silent = false, bool deferred = false) {
        using Fn = void(*)(IConsole*, const char*, bool, bool);
        reinterpret_cast<Fn>((*reinterpret_cast<void***>(this))[33])(this, command, silent, deferred);
    }
};

struct SSystemInitParams {
    void* hInstance;                  // 0x000
    void* hWnd;                       // 0x008
    void* pLog;                       // 0x010: SDK candidate name
    void* pLogCallback;               // 0x018: SDK candidate name
    void* pUserCallback;              // 0x020: confirmed callback at system RVA 0x371BD
    const char* sLogFileName;         // 0x028: Editor.log anchor
    void* pValidator;                 // 0x030: SDK candidate name
    void* pPrintSync;                 // 0x038: SDK candidate name
    char szSystemCmdLine[2048];       // 0x040
    char szUserPath[256];             // 0x840: candidate name, extent confirmed
    char szBinariesDir[256];          // 0x940: framework DLL loader consumes it
    bool bEditor;                     // 0xA40
    bool bPreview;                    // 0xA41: candidate name
    bool bTestMode;                   // 0xA42: candidate name
    bool bServer;                     // 0xA43: CSystem+0x6F5
    bool bExecuteCommandLine;         // 0xA44: default true; Init calls system +0x4A8
    std::uint8_t unknownFlags[10];     // 0xA45..0xA4E: all default zero
    std::uint8_t alignment_A4F;
    ISystem* pSystem;                 // 0xA50: reused by CryAction::Init
    void* pCheckFunc;                 // 0xA58: editor writes a code pointer
    void* pProtectedFunctions[10];    // 0xA60: extent confirmed; SDK candidate name
    void* pCvarsDefault;              // 0xAB0: SDK candidate name

    SSystemInitParams() noexcept {
        std::memset(this, 0, sizeof(*this));
        bExecuteCommandLine = true;
    }
};
static_assert(sizeof(void*) == 8, "Build x64 only");
static_assert(sizeof(bool) == 1, "One-byte engine flags required");
static_assert(alignof(SSystemInitParams) == 8, "Default x64 packing required");
static_assert(offsetof(SSystemInitParams, sLogFileName) == 0x28, "ABI");
static_assert(offsetof(SSystemInitParams, szSystemCmdLine) == 0x40, "ABI");
static_assert(offsetof(SSystemInitParams, szUserPath) == 0x840, "ABI");
static_assert(offsetof(SSystemInitParams, szBinariesDir) == 0x940, "ABI");
static_assert(offsetof(SSystemInitParams, bEditor) == 0xA40, "ABI");
static_assert(offsetof(SSystemInitParams, bExecuteCommandLine) == 0xA44, "ABI");
static_assert(offsetof(SSystemInitParams, bServer) == 0xA43, "ABI");
static_assert(offsetof(SSystemInitParams, pSystem) == 0xA50, "ABI");
static_assert(offsetof(SSystemInitParams, pCheckFunc) == 0xA58, "ABI");
static_assert(offsetof(SSystemInitParams, pProtectedFunctions) == 0xA60, "ABI");
static_assert(offsetof(SSystemInitParams, pCvarsDefault) == 0xAB0, "ABI");
static_assert(sizeof(SSystemInitParams) == 0xAB8, "Recovered layout, no speculative tail");

template<class Fn> inline Fn Slot(void* object, std::size_t index) {
    return reinterpret_cast<Fn>((*reinterpret_cast<void***>(object))[index]);
}

struct ISystem {
    // vtable +0x008, function RVA 0x1A0720; engine-owned lifetime.
    void Release() { Slot<void(*)(ISystem*)>(this, 1)(this); }
    IConsole* GetIConsole() { return Slot<IConsole*(*)(ISystem*)>(this, 59)(this); }
    void* GetIHardwareMouse() { return Slot<void*(*)(ISystem*)>(this, 35)(this); }
    void* GetIRenderer() { return Slot<void*(*)(ISystem*)>(this, 68)(this); }
};

struct IGame {
    bool Init(IGameFramework* framework) {
        return Slot<bool(*)(IGame*, IGameFramework*)>(this, 1)(this, framework);
    }
    void Shutdown() { Slot<void(*)(IGame*)>(this, 4)(this); }
    int Update(bool focused, unsigned flags) {
        return Slot<int(*)(IGame*, bool, unsigned)>(this, 5)(this, focused, flags);
    }
};

// Physical return storage for MSVC's nontrivial IGameRef result. Its one field
// points to the game pointer inside CGameStartup, rather than to IGame itself.
struct GameRefStorage {
    IGame** indirect;
    IGame* Get() const { return indirect ? *indirect : nullptr; }
};
static_assert(sizeof(GameRefStorage) == 8, "IGameRef storage");

struct IGameStartup {
    IGame* Init(SSystemInitParams& params, GameRefStorage* liveReference = nullptr) {
        GameRefStorage result{};
        // Explicit machine ABI: RCX=this, RDX=result, R8=&params, RAX=result.
        // Do not change this to IGame* (*)(IGameStartup*, SSystemInitParams*).
        Slot<GameRefStorage*(*)(IGameStartup*, GameRefStorage*, SSystemInitParams*)>
            (this, 1)(this, &result, &params);
        if (liveReference) *liveReference = result;
        return result.Get();
    }
    void Shutdown() { Slot<void(*)(IGameStartup*)>(this, 2)(this); }
    int Update(bool focused, unsigned flags) {
        return Slot<int(*)(IGameStartup*, bool, unsigned)>(this, 3)(this, focused, flags);
    }
    int Run(const char* autoStartLevelName = nullptr) {
        return Slot<int(*)(IGameStartup*, const char*)>(this, 7)(this, autoStartLevelName);
    }
    // Slots 4..6 (restart/patch queries) and 8 (reset) exist but aren't needed here.
};
using CreateSystemInterfaceFn = ISystem*(*)(SSystemInitParams&);
using CreateGameStartup2Fn = IGameStartup*(*)();
using CreateGameFn = IGame*(*)(IGameFramework*);
} // namespace cry2
