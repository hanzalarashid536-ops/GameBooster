#pragma once

/**
 * ProcessEngine.h
 * ===============
 * Game Booster backend engine — Process scanning, safe termination,
 * and memory optimisation subsystem.
 *
 * Three pillars:
 *   1. ProcessScanner    — EnumProcesses + OpenProcess with full metadata
 *   2. ProcessTerminator — Whitelist-guarded safe kill with privilege check
 *   3. MemoryOptimizer   — Working-set trim + Standby/Modified list flush
 *                          via NtSetSystemInformation (with documented fallbacks)
 *
 * Compiler / linker requirements (MSVC, Windows 10+):
 *   /std:c++17  /EHsc  /W4
 *   psapi.lib  ntdll.lib  advapi32.lib
 *
 * All three classes are independent; compose them as needed:
 *
 *   GameBooster::ProcessScanner    scanner;
 *   GameBooster::ProcessTerminator killer;
 *   GameBooster::MemoryOptimizer   memopt;
 *
 *   auto procs  = scanner.Scan();
 *   auto report = killer.TerminateNonEssential(procs);
 *   memopt.FlushStandbyList();
 *   memopt.TrimWorkingSets(procs);
 */

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#define PSAPI_VERSION 1    // Use older PSAPI (available on XP+, works on Win10)

#include <windows.h>
#include <psapi.h>         // EnumProcesses, GetProcessMemoryInfo, etc.
#include <tlhelp32.h>      // CreateToolhelp32Snapshot (parent PID lookup)
#include <winternl.h>      // SYSTEM_INFORMATION_CLASS, NtSetSystemInformation

#include <string>
#include <vector>
#include <unordered_set>
#include <unordered_map>
#include <functional>
#include <optional>
#include <chrono>
#include <cstdint>

#pragma comment(lib, "psapi.lib")
#pragma comment(lib, "ntdll.lib")
#pragma comment(lib, "advapi32.lib")

namespace GameBooster {

// ─── Forward declarations ─────────────────────────────────────────────────────
struct ProcessInfo;
struct TerminationReport;
struct MemoryOptReport;

// ═══════════════════════════════════════════════════════════════════════════════
//  ProcessInfo — Snapshot of a running process
// ═══════════════════════════════════════════════════════════════════════════════

struct ProcessInfo {
    DWORD        pid              = 0;
    DWORD        parentPid        = 0;
    std::wstring exeName;           // e.g. L"chrome.exe"
    std::wstring fullPath;          // e.g. L"C:\Program Files\Google\Chrome\..."
    SIZE_T       workingSetBytes   = 0;   // Current physical RAM usage
    SIZE_T       privateBytes      = 0;   // Private committed memory
    DWORD        sessionId         = 0;
    int          basePriority      = 0;
    bool         isElevated        = false;
    bool         isCritical        = false; // Marked critical by OS

    // Computed by ProcessTerminator
    bool         isSafeToKill     = false;
    std::wstring killBlockReason;   // Populated when isSafeToKill == false
};

// ═══════════════════════════════════════════════════════════════════════════════
//  TerminationReport — Results of a TerminateNonEssential() call
// ═══════════════════════════════════════════════════════════════════════════════

struct TerminationReport {
    struct Entry {
        ProcessInfo  info;
        bool         terminated  = false;
        DWORD        errorCode   = 0;
        std::wstring errorMsg;
    };

    std::vector<Entry> killed;     // Successfully terminated
    std::vector<Entry> skipped;    // Protected / not safe to kill
    std::vector<Entry> failed;     // Attempted but failed

    SIZE_T totalRamFreedBytes = 0;
    std::chrono::milliseconds elapsed{0};
};

// ═══════════════════════════════════════════════════════════════════════════════
//  MemoryOptReport — Results of a memory optimisation pass
// ═══════════════════════════════════════════════════════════════════════════════

struct MemoryOptReport {
    bool  standbyListFlushed   = false;
    bool  modifiedListFlushed  = false;
    DWORD standbyFlushError    = 0;

    DWORD workingSetsProcessed = 0;
    DWORD workingSetsTrimmed   = 0;
    DWORD workingSetsFailed    = 0;

    SIZE_T estimatedBytesFreed = 0;
    std::chrono::milliseconds elapsed{0};
};

// ═══════════════════════════════════════════════════════════════════════════════
//  §1  ProcessScanner
// ═══════════════════════════════════════════════════════════════════════════════

/**
 * Enumerates all running processes and collects rich metadata for each.
 *
 * APIs used:
 *   - EnumProcesses              (psapi)  — initial PID list
 *   - OpenProcess                         — metadata handles
 *   - QueryFullProcessImageNameW          — full exe path
 *   - GetProcessMemoryInfo                — working set / private bytes
 *   - CreateToolhelp32Snapshot            — parent PID
 *   - OpenProcessToken + GetTokenInformation — elevation status
 */
class ProcessScanner {
public:
    struct ScanOptions {
        bool includeSystemProcesses = true;
        bool fetchFullPath          = true;
        bool fetchMemoryInfo        = true;
        bool fetchElevation         = true;
        bool fetchCriticalFlag      = true;
        DWORD minWorkingSetMB       = 0;   // 0 = no filter
    };

    explicit ProcessScanner() = default;

    std::vector<ProcessInfo> Scan(const ScanOptions& opts) const;

    DWORD LastError() const noexcept { return m_lastError; }

    // Exposed for ProcessTerminator parent-PID lookup
    static DWORD GetParentPid(DWORD pid);

private:
    mutable DWORD m_lastError = 0;

    static bool  FetchBasicInfo(HANDLE hProc, ProcessInfo& out);
    static bool  FetchMemoryInfo(HANDLE hProc, ProcessInfo& out);
    static bool  FetchElevation(HANDLE hProc, ProcessInfo& out);
    static bool  FetchCriticalFlag(HANDLE hProc, ProcessInfo& out);

    static std::unordered_map<DWORD, DWORD> BuildParentMap();
};

// ═══════════════════════════════════════════════════════════════════════════════
//  §2  ProcessTerminator
// ═══════════════════════════════════════════════════════════════════════════════

/**
 * Multi-layer whitelist guard + graceful/force termination.
 *
 * Protection layers (any match = process is protected):
 *   L0 — Hardcoded OS kernel/session critical list
 *   L1 — Current process self-protection + parent protection
 *   L2 — IsProcessCritical() Win32 API
 *   L3 — Session 0 guard
 *   L4 — User-supplied custom whitelist (name or PID)
 *   L5 — Elevation guard (target elevated, we are not)
 */
class ProcessTerminator {
public:
    struct TerminationOptions {
        bool  dryRun             = false;
        bool  gracefulFirst      = true;
        DWORD gracefulTimeoutMs  = 2500;
        DWORD terminateExitCode  = 0;
        bool  skipSession0       = true;
        std::unordered_set<std::wstring> customWhitelist;    // lowercase exe names
        std::unordered_set<DWORD>        customPidWhitelist;
    };

    explicit ProcessTerminator();

    TerminationReport TerminateNonEssential(
        const std::vector<ProcessInfo>& processes,
        const TerminationOptions& opts);

    void Evaluate(ProcessInfo& info, const TerminationOptions& opts) const;
    const std::unordered_set<std::wstring>& OsWhitelist() const noexcept {
        return m_osWhitelist;
    }

    DWORD LastError() const noexcept { return m_lastError; }

private:
    mutable DWORD m_lastError = 0;
    std::unordered_set<std::wstring> m_osWhitelist;

    void    BuildOsWhitelist();
    bool    IsSelfOrParent(DWORD pid) const;
    bool    TryGracefulClose(DWORD pid, DWORD timeoutMs) const;

    static bool QueryProcessCritical(HANDLE hProc) noexcept;
};

// ═══════════════════════════════════════════════════════════════════════════════
//  §3  MemoryOptimizer
// ═══════════════════════════════════════════════════════════════════════════════

/**
 * Working-set trim + System memory list flush.
 *
 * A) Working Set Trim
 *    EmptyWorkingSet / SetProcessWorkingSetSizeEx — pages out background
 *    processes. Safe: OS pages them back in transparently on demand.
 *
 * B) System Memory List Flush (NtSetSystemInformation)
 *    Flushes Standby and Modified page lists to reclaim physical RAM.
 *    Uses SystemMemoryListInformation (0x50) class — undocumented but stable
 *    since Windows 8, used by Sysinternals RAMMap and Process Hacker.
 *    Requires SeIncreaseQuotaPrivilege (granted to Administrators).
 *
 *    Commands:
 *      MemoryFlushModifiedList        (3) — dirty pages → standby
 *      MemoryPurgeStandbyList         (4) — standby → free pool
 *      MemoryFlushAndPurgeStandbyList (5) — combined (preferred)
 *
 *    Documented fallback: SetSystemFileCacheSize (partially reclaims file
 *    cache but does NOT flush the standby list — provided as last resort).
 */
class MemoryOptimizer {
public:
    struct OptimizationOptions {
        bool trimWorkingSets         = true;
        bool flushModifiedList       = true;
        bool flushStandbyList        = true;
        bool skipSelf                = true;
        bool requireElevation        = true;
        DWORD workingSetTargetBytes  = 0;    // 0 = minimum (EmptyWorkingSet)
    };

    explicit MemoryOptimizer();

    MemoryOptReport TrimWorkingSets(
        const std::vector<ProcessInfo>& processes,
        const OptimizationOptions& opts);

    MemoryOptReport FlushSystemMemoryLists(const OptimizationOptions& opts);

    MemoryOptReport OptimizeAll(
        const std::vector<ProcessInfo>& processes,
        const OptimizationOptions& opts);

    bool HasRequiredPrivileges() const noexcept;
    bool IsElevated() const noexcept;

    DWORD LastError() const noexcept { return m_lastError; }

private:
    mutable DWORD m_lastError = 0;

    using NtSetSystemInformation_t =
        NTSTATUS(NTAPI*)(SYSTEM_INFORMATION_CLASS, PVOID, ULONG);
    NtSetSystemInformation_t m_pfnNtSetSysInfo = nullptr;

    enum MemoryListCommand : ULONG {
        MemoryFlushModifiedList        = 3,
        MemoryPurgeStandbyList         = 4,
        MemoryFlushAndPurgeStandbyList = 5,
    };

    bool EnablePrivilege(LPCWSTR privilegeName) noexcept;
    bool FlushListWithNt(MemoryListCommand cmd, DWORD& errorOut) noexcept;
    bool FlushWithFileCacheFallback() noexcept;

    void ResolveNtApi() noexcept;
};

} // namespace GameBooster
