/**
 * ProcessEngine.cpp
 * =================
 * Game Booster backend engine implementation.
 *
 * Build (MSVC, elevated Developer Command Prompt):
 *   cl /EHsc /std:c++17 /W4 /O2 /DUNICODE /D_UNICODE ^
 *      ProcessEngine.cpp ^
 *      /link psapi.lib ntdll.lib advapi32.lib
 */

#include "ProcessEngine.h"

#include <algorithm>
#include <cassert>
#include <cctype>
#include <cwctype>
#include <iterator>
#include <sstream>

// ── PSAPI / TH32 ──────────────────────────────────────────────────────────────
#include <psapi.h>
#include <tlhelp32.h>

// ── Undocumented NT internals we need ─────────────────────────────────────────
// NtSetSystemInformation lives in ntdll but has no public import lib header
// that exposes SYSTEM_MEMORY_LIST_INFORMATION.  We declare what we need here.
#ifndef SE_INC_QUOTA_NAME
#define SE_INC_QUOTA_NAME L"SeIncreaseQuotaPrivilege"
#endif
#ifndef SE_PROF_SINGLE_PROCESS_NAME
#define SE_PROF_SINGLE_PROCESS_NAME L"SeProfileSingleProcessPrivilege"
#endif

// SystemMemoryListInformation class index (stable since Windows 8)
static constexpr SYSTEM_INFORMATION_CLASS kSystemMemoryListInfo =
    static_cast<SYSTEM_INFORMATION_CLASS>(0x50);

// The input structure for flushing the memory list
struct SYSTEM_MEMORY_LIST_COMMAND {
    ULONG Command; // see MemoryListCommand enum
};

namespace GameBooster {

// ═══════════════════════════════════════════════════════════════════════════════
//  Internal helpers
// ═══════════════════════════════════════════════════════════════════════════════

namespace {

// Convert wide string to lowercase (in-place)
inline std::wstring ToLower(std::wstring s) {
    std::transform(s.begin(), s.end(), s.begin(),
                   [](wchar_t c) { return static_cast<wchar_t>(std::towlower(c)); });
    return s;
}

// Extract filename from a full path (last component)
inline std::wstring BaseName(const std::wstring& path) {
    auto pos = path.find_last_of(L"\\/");
    return (pos == std::wstring::npos) ? path : path.substr(pos + 1);
}

// Format a Win32 error as a readable string
std::wstring Win32ErrorMsg(DWORD code) {
    wchar_t buf[512] = {};
    ::FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
                     nullptr, code,
                     MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT),
                     buf, static_cast<DWORD>(std::size(buf)), nullptr);
    // Trim trailing whitespace / CRLF
    std::wstring s(buf);
    while (!s.empty() && (s.back() == L'\n' || s.back() == L'\r' || s.back() == L' '))
        s.pop_back();
    return s;
}

// Simple RAII process handle guard
struct ProcHandle {
    HANDLE h = INVALID_HANDLE_VALUE;
    explicit ProcHandle(HANDLE handle) : h(handle) {}
    ~ProcHandle() { if (h && h != INVALID_HANDLE_VALUE) ::CloseHandle(h); }
    operator HANDLE() const { return h; }
    bool valid() const { return h && h != INVALID_HANDLE_VALUE; }
    
    // Delete Copy Assignment
    ProcHandle(const ProcHandle&) = delete;
    ProcHandle& operator=(const ProcHandle&) = delete;
    
    // Add Move Semantics for MinGW Compatibility
    ProcHandle(ProcHandle&& other) noexcept : h(other.h) { other.h = INVALID_HANDLE_VALUE; }
    ProcHandle& operator=(ProcHandle&& other) noexcept {
        if (this != &other) {
            if (h && h != INVALID_HANDLE_VALUE) ::CloseHandle(h);
            h = other.h;
            other.h = INVALID_HANDLE_VALUE;
        }
        return *this;
    }
};

// Get current process session ID
DWORD CurrentSessionId() {
    DWORD sid = 0;
    ::ProcessIdToSessionId(::GetCurrentProcessId(), &sid);
    return sid;
}

} // anonymous namespace


// ═══════════════════════════════════════════════════════════════════════════════
//  §1  ProcessScanner implementation
// ═══════════════════════════════════════════════════════════════════════════════

// ── Parent PID via Toolhelp snapshot ─────────────────────────────────────────

std::unordered_map<DWORD, DWORD> ProcessScanner::BuildParentMap() {
    std::unordered_map<DWORD, DWORD> map;

    HANDLE hSnap = ::CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (hSnap == INVALID_HANDLE_VALUE) return map;

    PROCESSENTRY32W pe = {};
    pe.dwSize = sizeof(pe);

    if (::Process32FirstW(hSnap, &pe)) {
        do {
            map[pe.th32ProcessID] = pe.th32ParentProcessID;
        } while (::Process32NextW(hSnap, &pe));
    }
    ::CloseHandle(hSnap);
    return map;
}

DWORD ProcessScanner::GetParentPid(DWORD pid) {
    // Fast single-process lookup using NtQueryInformationProcess
    // (avoids a full snapshot just for one PID)
    using NtQIP_t = NTSTATUS(NTAPI*)(HANDLE, PROCESSINFOCLASS, PVOID, ULONG, PULONG);
    static auto pfn = reinterpret_cast<NtQIP_t>(
        ::GetProcAddress(::GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationProcess"));

    if (pfn) {
        ProcHandle hProc(::OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, pid));
        if (hProc.valid()) {
            PROCESS_BASIC_INFORMATION pbi{};
            if (pfn(hProc, ProcessBasicInformation, &pbi, sizeof(pbi), nullptr) == 0) {
                return static_cast<DWORD>(reinterpret_cast<uintptr_t>(pbi.InheritedFromUniqueProcessId));
                // Reserved3 == InheritedFromUniqueProcessId
            }
        }
    }
    return 0;
}

// ── FetchBasicInfo: exe name + full path + session + priority ─────────────────

bool ProcessScanner::FetchBasicInfo(HANDLE hProc, ProcessInfo& out) {
    // Full image name (Win Vista+) — much more reliable than GetModuleFileNameEx
    wchar_t pathBuf[MAX_PATH * 2] = {};
    DWORD   pathLen = static_cast<DWORD>(std::size(pathBuf));
    if (::QueryFullProcessImageNameW(hProc, 0, pathBuf, &pathLen)) {
        out.fullPath = pathBuf;
        out.exeName  = BaseName(out.fullPath);
    } else {
        // Fallback for protected processes (e.g. antivirus)
        wchar_t exeBuf[MAX_PATH] = {};
        if (::GetProcessImageFileNameW(hProc, exeBuf, MAX_PATH)) {
            out.fullPath = exeBuf;
            out.exeName  = BaseName(out.fullPath);
        }
    }

    ::ProcessIdToSessionId(out.pid, &out.sessionId);

    // Base priority class
    out.basePriority = static_cast<int>(::GetPriorityClass(hProc));

    return !out.exeName.empty();
}

// ── FetchMemoryInfo ───────────────────────────────────────────────────────────

bool ProcessScanner::FetchMemoryInfo(HANDLE hProc, ProcessInfo& out) {
    PROCESS_MEMORY_COUNTERS_EX pmc = {};
    pmc.cb = sizeof(pmc);
    if (::GetProcessMemoryInfo(hProc, reinterpret_cast<PROCESS_MEMORY_COUNTERS*>(&pmc),
                               sizeof(pmc))) {
        out.workingSetBytes = pmc.WorkingSetSize;
        out.privateBytes    = pmc.PrivateUsage;
        return true;
    }
    return false;
}

// ── FetchElevation ────────────────────────────────────────────────────────────

bool ProcessScanner::FetchElevation(HANDLE hProc, ProcessInfo& out) {
    HANDLE hToken = nullptr;
    if (!::OpenProcessToken(hProc, TOKEN_QUERY, &hToken)) return false;

    TOKEN_ELEVATION elev = {};
    DWORD returned       = 0;
    bool  ok = ::GetTokenInformation(hToken, TokenElevation,
                                     &elev, sizeof(elev), &returned) != FALSE;
    if (ok) out.isElevated = (elev.TokenIsElevated != 0);

    ::CloseHandle(hToken);
    return ok;
}

// ── FetchCriticalFlag ─────────────────────────────────────────────────────────
//
// IsProcessCritical was added in Windows 8.1.  Load it dynamically so the
// code still compiles/runs on older SDKs.

bool ProcessScanner::FetchCriticalFlag(HANDLE hProc, ProcessInfo& out) {
    using IsProcessCritical_t = BOOL(WINAPI*)(HANDLE, PBOOL);
    static auto pfn = reinterpret_cast<IsProcessCritical_t>(
        ::GetProcAddress(::GetModuleHandleW(L"kernel32.dll"), "IsProcessCritical"));

    if (!pfn) return false;

    BOOL critical = FALSE;
    if (pfn(hProc, &critical)) {
        out.isCritical = (critical != FALSE);
        return true;
    }
    return false;
}

// ── Scan ──────────────────────────────────────────────────────────────────────

std::vector<ProcessInfo> ProcessScanner::Scan(const ScanOptions& opts) const {
    std::vector<ProcessInfo> result;
    m_lastError = 0;

    // ── 1. Enumerate all PIDs ─────────────────────────────────────────────────
    std::vector<DWORD> pids(1024);
    DWORD bytesReturned = 0;

    // EnumProcesses may need multiple calls if the buffer is too small
    while (true) {
        if (!::EnumProcesses(pids.data(),
                             static_cast<DWORD>(pids.size() * sizeof(DWORD)),
                             &bytesReturned)) {
            m_lastError = ::GetLastError();
            return result;
        }
        if (bytesReturned < pids.size() * sizeof(DWORD)) break; // buffer was big enough
        pids.resize(pids.size() * 2); // grow and retry
    }

    DWORD pidCount = bytesReturned / sizeof(DWORD);

    // ── 2. Build parent PID map once (single snapshot = consistent view) ──────
    auto parentMap = BuildParentMap();

    result.reserve(pidCount);

    // ── 3. Per-PID metadata fetch ─────────────────────────────────────────────
    for (DWORD i = 0; i < pidCount; ++i) {
        DWORD pid = pids[i];
        if (pid == 0) continue; // System Idle Process — always skip

        ProcessInfo info;
        info.pid = pid;

        // Parent PID from snapshot map (fast, no extra open needed)
        auto it = parentMap.find(pid);
        info.parentPid = (it != parentMap.end()) ? it->second : 0;

        // We need at minimum PROCESS_QUERY_LIMITED_INFORMATION to get the
        // image name.  Requesting more allows memory info.
        DWORD access = PROCESS_QUERY_INFORMATION | PROCESS_VM_READ;
        ProcHandle hProc(::OpenProcess(access, FALSE, pid));

        if (!hProc.valid()) {
            // Fall back to limited access (works on protected processes)
            access = PROCESS_QUERY_LIMITED_INFORMATION;
            hProc  = ProcHandle(::OpenProcess(access, FALSE, pid));
        }
        if (!hProc.valid()) continue; // Can't open (kernel process, etc.)

        if (opts.fetchFullPath)  FetchBasicInfo(hProc, info);
        if (opts.fetchMemoryInfo) FetchMemoryInfo(hProc, info);
        if (opts.fetchElevation)  FetchElevation(hProc, info);
        if (opts.fetchCriticalFlag) FetchCriticalFlag(hProc, info);

        // Apply minimum working set filter
        if (opts.minWorkingSetMB > 0) {
            SIZE_T threshold = static_cast<SIZE_T>(opts.minWorkingSetMB) * 1024 * 1024;
            if (info.workingSetBytes < threshold) continue;
        }

        if (!opts.includeSystemProcesses && info.sessionId == 0) continue;

        result.push_back(std::move(info));
    }

    return result;
}


// ═══════════════════════════════════════════════════════════════════════════════
//  §2  ProcessTerminator implementation
// ═══════════════════════════════════════════════════════════════════════════════

// ── OS Whitelist ──────────────────────────────────────────────────────────────
//
// This list is intentionally conservative.  When in doubt, a process is spared.
// All entries MUST be lowercase.

void ProcessTerminator::BuildOsWhitelist() {
    m_osWhitelist = {
        // ── Session / Login critical ─────────────────────────────────────────
        L"csrss.exe",          // Client/Server Runtime — BSOD if killed
        L"winlogon.exe",       // Windows login / session manager
        L"wininit.exe",        // Windows initialization
        L"smss.exe",           // Session Manager Subsystem
        L"lsass.exe",          // Local Security Authority — authentication
        L"lsaiso.exe",         // LSASS Isolated (Credential Guard)
        L"services.exe",       // Service Control Manager
        L"svchost.exe",        // Service host — DO NOT kill indiscriminately
        L"ntoskrnl.exe",       // Kernel image (rarely appears in user-mode lists)
        L"system",             // PID 4 "System" process

        // ── Core Windows infrastructure ──────────────────────────────────────
        L"dwm.exe",            // Desktop Window Manager — kills display
        L"explorer.exe",       // Shell — killing causes desktop to disappear
        L"taskmgr.exe",        // Task Manager — protect from self-kill
        L"conhost.exe",        // Console host — may be parent of child processes
        L"dllhost.exe",        // COM surrogate — many system COM servers
        L"sihost.exe",         // Shell infrastructure host
        L"ctfmon.exe",         // Text input / IME
        L"fontdrvhost.exe",    // Font driver host
        L"audiodg.exe",        // Windows Audio Device Graph
        L"dashost.exe",        // Device Association Service host
        L"runtimebroker.exe",  // UWP / AppX permission broker
        L"taskhostw.exe",      // Task scheduler host
        L"userinit.exe",       // Logon initialization
        L"unsecapp.exe",       // WMI provider host

        // ── Security / AV (killing these can trigger BSOD or disable protection)
        L"mpcmdrun.exe",       // Windows Defender CLI
        L"msmpeng.exe",        // Windows Defender engine
        L"nissrv.exe",         // Defender network inspection
        L"securityhealthservice.exe",
        L"smartscreen.exe",

        // ── Hardware / Driver related ─────────────────────────────────────────
        L"spoolsv.exe",        // Print spooler
        L"wlanext.exe",        // WLAN extensibility module
        L"wudfhost.exe",       // Windows Driver Foundation host
        L"compat telrunner.exe",

        // ── Our own booster ───────────────────────────────────────────────────
        L"gamebooster.exe",
        L"gamebooster64.exe",
    };
}

// ── Constructor ───────────────────────────────────────────────────────────────

ProcessTerminator::ProcessTerminator() {
    BuildOsWhitelist();
}

// ── Self / parent protection ──────────────────────────────────────────────────

bool ProcessTerminator::IsSelfOrParent(DWORD pid) const {
    if (pid == ::GetCurrentProcessId()) return true;

    // Protect our parent process (the launcher / GUI frontend)
    DWORD parentPid = ProcessScanner::GetParentPid(::GetCurrentProcessId());
    return (pid == parentPid);
}

// ── IsProcessCritical wrapper ─────────────────────────────────────────────────

bool ProcessTerminator::QueryProcessCritical(HANDLE hProc) noexcept {
    using IsProcessCritical_t = BOOL(WINAPI*)(HANDLE, PBOOL);
    static auto pfn = reinterpret_cast<IsProcessCritical_t>(
        ::GetProcAddress(::GetModuleHandleW(L"kernel32.dll"), "IsProcessCritical"));
    if (!pfn) return false;

    BOOL critical = FALSE;
    return pfn(hProc, &critical) && (critical != FALSE);
}

// ── Graceful close via WM_CLOSE ───────────────────────────────────────────────
//
// Enumerates top-level windows owned by the target PID and posts WM_CLOSE.
// Then waits up to timeoutMs for the process to exit.

static BOOL CALLBACK EnumWindowsForClose(HWND hwnd, LPARAM lParam) {
    DWORD targetPid = static_cast<DWORD>(lParam);
    DWORD windowPid = 0;
    ::GetWindowThreadProcessId(hwnd, &windowPid);
    if (windowPid == targetPid && ::IsWindowVisible(hwnd)) {
        ::PostMessageW(hwnd, WM_CLOSE, 0, 0);
    }
    return TRUE; // Continue enumeration
}

bool ProcessTerminator::TryGracefulClose(DWORD pid, DWORD timeoutMs) const {
    ::EnumWindows(EnumWindowsForClose, static_cast<LPARAM>(pid));

    // Wait for the process to exit
    ProcHandle hProc(::OpenProcess(SYNCHRONIZE, FALSE, pid));
    if (!hProc.valid()) return true; // Already gone

    return ::WaitForSingleObject(hProc, timeoutMs) == WAIT_OBJECT_0;
}

// ── Evaluate (single process) ─────────────────────────────────────────────────

void ProcessTerminator::Evaluate(ProcessInfo& info,
                                  const TerminationOptions& opts) const {
    info.isSafeToKill   = false;
    info.killBlockReason.clear();

    auto Protect = [&](const wchar_t* reason) {
        info.killBlockReason = reason;
    };

    // ── L0: Hardcoded OS critical list ────────────────────────────────────────
    std::wstring lowerName = ToLower(info.exeName);
    if (m_osWhitelist.count(lowerName)) {
        Protect(L"OS critical process (hardcoded whitelist)");
        return;
    }

    // ── L1: Self / parent protection ─────────────────────────────────────────
    if (IsSelfOrParent(info.pid)) {
        Protect(L"Self or parent process");
        return;
    }

    // ── L2: Windows IsProcessCritical flag ───────────────────────────────────
    if (info.isCritical) {
        Protect(L"Marked critical by OS (IsProcessCritical)");
        return;
    }

    // ── L3: Session 0 guard ───────────────────────────────────────────────────
    if (opts.skipSession0 && info.sessionId == 0) {
        Protect(L"Session 0 system process");
        return;
    }

    // ── L4: User-supplied custom whitelist ────────────────────────────────────
    if (!opts.customWhitelist.empty()) {
        if (opts.customWhitelist.count(ToLower(info.exeName))) {
            Protect(L"User-defined whitelist (name)");
            return;
        }
    }
    if (!opts.customPidWhitelist.empty()) {
        if (opts.customPidWhitelist.count(info.pid)) {
            Protect(L"User-defined whitelist (PID)");
            return;
        }
    }

    // ── L5: Elevation guard ───────────────────────────────────────────────────
    // We can only reliably terminate a process whose token is <= our own.
    // Attempting to kill a higher-integrity process will fail with
    // ERROR_ACCESS_DENIED even with PROCESS_TERMINATE rights.
    if (info.isElevated) {
        // Check if we ourselves are elevated; if we are, elevated targets are fine.
        static bool selfElevated = []() -> bool {
            HANDLE tok = nullptr;
            if (!::OpenProcessToken(::GetCurrentProcess(), TOKEN_QUERY, &tok)) return false;
            TOKEN_ELEVATION elev = {};
            DWORD ret = 0;
            bool ok = ::GetTokenInformation(tok, TokenElevation, &elev, sizeof(elev), &ret) != FALSE;
            ::CloseHandle(tok);
            return ok && (elev.TokenIsElevated != 0);
        }();

        if (!selfElevated) {
            Protect(L"Target is elevated; we lack sufficient privilege");
            return;
        }
    }

    // All guards passed — safe to kill
    info.isSafeToKill = true;
}

// ── TerminateNonEssential ─────────────────────────────────────────────────────

TerminationReport ProcessTerminator::TerminateNonEssential(
    const std::vector<ProcessInfo>& processes,
    const TerminationOptions& opts)
{
    TerminationReport report;
    auto tStart = std::chrono::steady_clock::now();
    m_lastError  = 0;

    for (const auto& origInfo : processes) {
        ProcessInfo info = origInfo; // local mutable copy
        Evaluate(info, opts);

        if (!info.isSafeToKill) {
            TerminationReport::Entry e;
            e.info = info;
            report.skipped.push_back(std::move(e));
            continue;
        }

        // ── Dry run — evaluate only, don't actually kill ──────────────────────
        if (opts.dryRun) {
            TerminationReport::Entry e;
            e.info       = info;
            e.terminated = false;
            e.errorMsg   = L"[DryRun] Would have terminated";
            report.killed.push_back(std::move(e));
            continue;
        }

        // ── Open with PROCESS_TERMINATE rights ────────────────────────────────
        ProcHandle hProc(::OpenProcess(
            PROCESS_TERMINATE | SYNCHRONIZE, FALSE, info.pid));

        if (!hProc.valid()) {
            TerminationReport::Entry e;
            e.info      = info;
            e.errorCode = ::GetLastError();
            e.errorMsg  = Win32ErrorMsg(e.errorCode);
            report.failed.push_back(std::move(e));
            continue;
        }

        bool terminated = false;

        // ── Attempt graceful close first (WM_CLOSE) ───────────────────────────
        if (opts.gracefulFirst) {
            terminated = TryGracefulClose(info.pid, opts.gracefulTimeoutMs);
        }

        // ── Force terminate if graceful close didn't work ─────────────────────
        if (!terminated) {
            terminated = (::TerminateProcess(hProc, opts.terminateExitCode) != FALSE);
        }

        if (terminated) {
            TerminationReport::Entry e;
            e.info       = info;
            e.terminated = true;
            report.totalRamFreedBytes += info.workingSetBytes;
            report.killed.push_back(std::move(e));
        } else {
            TerminationReport::Entry e;
            e.info      = info;
            e.errorCode = ::GetLastError();
            e.errorMsg  = Win32ErrorMsg(e.errorCode);
            report.failed.push_back(std::move(e));
        }
    }

    auto tEnd    = std::chrono::steady_clock::now();
    report.elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(tEnd - tStart);
    return report;
}


// ═══════════════════════════════════════════════════════════════════════════════
//  §3  MemoryOptimizer implementation
// ═══════════════════════════════════════════════════════════════════════════════

// ── Constructor: resolve NtSetSystemInformation at runtime ───────────────────

MemoryOptimizer::MemoryOptimizer() {
    ResolveNtApi();
}

void MemoryOptimizer::ResolveNtApi() noexcept {
    HMODULE hNtdll = ::GetModuleHandleW(L"ntdll.dll");
    if (hNtdll) {
        m_pfnNtSetSysInfo = reinterpret_cast<NtSetSystemInformation_t>(
            ::GetProcAddress(hNtdll, "NtSetSystemInformation"));
    }
}

// ── IsElevated ────────────────────────────────────────────────────────────────

bool MemoryOptimizer::IsElevated() const noexcept {
    HANDLE tok = nullptr;
    if (!::OpenProcessToken(::GetCurrentProcess(), TOKEN_QUERY, &tok)) return false;
    TOKEN_ELEVATION elev = {};
    DWORD ret = 0;
    bool ok = ::GetTokenInformation(tok, TokenElevation, &elev, sizeof(elev), &ret) != FALSE;
    ::CloseHandle(tok);
    return ok && (elev.TokenIsElevated != 0);
}

// ── EnablePrivilege ────────────────────────────────────────────────────────────
//
// Enables a named privilege in the current process token.
// Required before calling NtSetSystemInformation for memory list commands.

bool MemoryOptimizer::EnablePrivilege(LPCWSTR privilegeName) noexcept {
    HANDLE hToken = nullptr;
    if (!::OpenProcessToken(::GetCurrentProcess(),
                            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &hToken)) {
        return false;
    }

    TOKEN_PRIVILEGES tp = {};
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;

    bool ok = ::LookupPrivilegeValueW(nullptr, privilegeName,
                                      &tp.Privileges[0].Luid) != FALSE
           && ::AdjustTokenPrivileges(hToken, FALSE, &tp, 0, nullptr, nullptr) != FALSE
           && ::GetLastError() == ERROR_SUCCESS; // AdjustTokenPrivileges "succeeds" even
                                                  // if the privilege isn't available

    ::CloseHandle(hToken);
    return ok;
}

bool MemoryOptimizer::HasRequiredPrivileges() const noexcept {
    // Check for SeIncreaseQuotaPrivilege (min required for standby flush)
    HANDLE hToken = nullptr;
    if (!::OpenProcessToken(::GetCurrentProcess(), TOKEN_QUERY, &hToken)) return false;

    DWORD  needed = 0;
    ::GetTokenInformation(hToken, TokenPrivileges, nullptr, 0, &needed);

    std::vector<BYTE> buf(needed);
    bool ok = false;

    if (::GetTokenInformation(hToken, TokenPrivileges, buf.data(), needed, &needed)) {
        auto* privs = reinterpret_cast<TOKEN_PRIVILEGES*>(buf.data());

        LUID luid = {};
        ::LookupPrivilegeValueW(nullptr, SE_INC_QUOTA_NAME, &luid);

        for (DWORD i = 0; i < privs->PrivilegeCount; ++i) {
            if (privs->Privileges[i].Luid.LowPart  == luid.LowPart &&
                privs->Privileges[i].Luid.HighPart == luid.HighPart) {
                ok = true;
                break;
            }
        }
    }
    ::CloseHandle(hToken);
    return ok;
}

// ── FlushListWithNt ───────────────────────────────────────────────────────────
//
// Calls NtSetSystemInformation(SystemMemoryListInformation, &cmd, sizeof(cmd)).
//
// This is the only way to flush the Standby list in user-mode without an
// undocumented kernel driver.  The function has been stable since Windows 8
// and is used by RAMMap (Sysinternals), Process Hacker, and others.
//
// Required privilege: SeIncreaseQuotaPrivilege (granted to Administrators).

bool MemoryOptimizer::FlushListWithNt(MemoryListCommand cmd,
                                       DWORD& errorOut) noexcept {
    if (!m_pfnNtSetSysInfo) {
        errorOut = ERROR_PROC_NOT_FOUND;
        return false;
    }

    SYSTEM_MEMORY_LIST_COMMAND input{ static_cast<ULONG>(cmd) };
    NTSTATUS status = m_pfnNtSetSysInfo(
        kSystemMemoryListInfo,
        &input,
        static_cast<ULONG>(sizeof(input))
    );

    if (status == 0) { // STATUS_SUCCESS
        errorOut = 0;
        return true;
    }

    // Convert NTSTATUS → Win32 for human-readable diagnostics
    errorOut = ::RtlNtStatusToDosError(status);
    return false;
}

// ── SetSystemFileCacheSize fallback ───────────────────────────────────────────
//
// SetSystemFileCacheSize(min, max, flags) with FILE_CACHE_MAX_HARD_ENABLE
// reduces the system file cache, which can free RAM indirectly.
// It does NOT flush the Standby list but is a fully documented public API.

bool MemoryOptimizer::FlushWithFileCacheFallback() noexcept {
    // Requires SeIncreaseQuotaPrivilege
    EnablePrivilege(SE_INC_QUOTA_NAME);

    // Set cache to minimum to release pages
    BOOL ok = ::SetSystemFileCacheSize(
        1,       // MinimumFileCacheSize (1 byte = request minimum)
        static_cast<SIZE_T>(-1), // MaximumFileCacheSize (–1 = no cap change)
        0        // Flags
    );
    m_lastError = ok ? 0 : ::GetLastError();
    return ok != FALSE;
}

// ── TrimWorkingSets ───────────────────────────────────────────────────────────
//
// EmptyWorkingSet forces the OS to page out all pageable pages from a process.
// This does NOT kill the process — pages are paged back in transparently when
// the process accesses them.  Effect is temporary but immediate.

MemoryOptReport MemoryOptimizer::TrimWorkingSets(
    const std::vector<ProcessInfo>& processes,
    const OptimizationOptions& opts)
{
    MemoryOptReport report;
    auto tStart = std::chrono::steady_clock::now();

    DWORD selfPid = ::GetCurrentProcessId();

    for (const auto& info : processes) {
        if (opts.skipSelf && info.pid == selfPid) continue;
        if (info.isCritical) continue; // Never trim critical OS processes

        report.workingSetsProcessed++;

        // Need PROCESS_SET_QUOTA + PROCESS_QUERY_INFORMATION
        ProcHandle hProc(::OpenProcess(
            PROCESS_SET_QUOTA | PROCESS_QUERY_INFORMATION, FALSE, info.pid));
        if (!hProc.valid()) {
            report.workingSetsFailed++;
            continue;
        }

        SIZE_T before = info.workingSetBytes;
        bool trimmed  = false;

        if (opts.workingSetTargetBytes == 0) {
            // EmptyWorkingSet — reduce to absolute minimum
            trimmed = (::EmptyWorkingSet(hProc) != FALSE);
        } else {
            // SetProcessWorkingSetSizeEx — set a soft cap
            trimmed = (::SetProcessWorkingSetSizeEx(
                hProc,
                opts.workingSetTargetBytes,  // minimum
                opts.workingSetTargetBytes * 2, // maximum = 2× minimum
                QUOTA_LIMITS_HARDWS_MIN_DISABLE | QUOTA_LIMITS_HARDWS_MAX_DISABLE
            ) != FALSE);
        }

        if (trimmed) {
            report.workingSetsTrimmed++;
            report.estimatedBytesFreed += before; // conservative estimate
        } else {
            report.workingSetsFailed++;
        }
    }

    auto tEnd    = std::chrono::steady_clock::now();
    report.elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(tEnd - tStart);
    return report;
}

// ── FlushSystemMemoryLists ────────────────────────────────────────────────────

MemoryOptReport MemoryOptimizer::FlushSystemMemoryLists(
    const OptimizationOptions& opts)
{
    MemoryOptReport report;
    auto tStart = std::chrono::steady_clock::now();

    if (opts.requireElevation && !IsElevated()) {
        m_lastError = ERROR_ELEVATION_REQUIRED;
        return report;
    }

    // Enable required privileges (Administrator token already has them assigned
    // but they may not be enabled by default in the current token).
    EnablePrivilege(SE_INC_QUOTA_NAME);
    EnablePrivilege(SE_PROF_SINGLE_PROCESS_NAME);

    // ── Flush Modified list first (dirty pages → standby) ────────────────────
    if (opts.flushModifiedList) {
        DWORD err = 0;
        report.modifiedListFlushed = FlushListWithNt(MemoryFlushModifiedList, err);
        if (!report.modifiedListFlushed) {
            m_lastError = err;
            // Non-fatal — attempt standby flush anyway
        }
    }

    // ── Flush Standby list (standby pages → free pool) ────────────────────────
    if (opts.flushStandbyList) {
        DWORD err = 0;
        // MemoryFlushAndPurgeStandbyList is the most thorough command.
        // Falls back to MemoryPurgeStandbyList if the combined command fails.
        report.standbyListFlushed = FlushListWithNt(MemoryFlushAndPurgeStandbyList, err);

        if (!report.standbyListFlushed) {
            report.standbyListFlushed = FlushListWithNt(MemoryPurgeStandbyList, err);
        }

        if (!report.standbyListFlushed) {
            report.standbyFlushError = err;
            m_lastError              = err;

            // ── Fallback: SetSystemFileCacheSize ──────────────────────────────
            // Not equivalent but partially reclaims file-cache memory.
            FlushWithFileCacheFallback();
        }
    }

    auto tEnd    = std::chrono::steady_clock::now();
    report.elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(tEnd - tStart);
    return report;
}

// ── OptimizeAll ───────────────────────────────────────────────────────────────

MemoryOptReport MemoryOptimizer::OptimizeAll(
    const std::vector<ProcessInfo>& processes,
    const OptimizationOptions& opts)
{
    // Trim individual working sets first (pages go to Standby list),
    // then flush Standby/Modified lists (pages become truly free).
    MemoryOptReport r1 = TrimWorkingSets(processes, opts);
    MemoryOptReport r2 = FlushSystemMemoryLists(opts);

    // Merge reports
    r2.workingSetsProcessed = r1.workingSetsProcessed;
    r2.workingSetsTrimmed   = r1.workingSetsTrimmed;
    r2.workingSetsFailed    = r1.workingSetsFailed;
    r2.estimatedBytesFreed  += r1.estimatedBytesFreed;
    r2.elapsed              += r1.elapsed;
    return r2;
}

} // namespace GameBooster


// ═══════════════════════════════════════════════════════════════════════════════
//  Demo / integration test  (compile with /DGAMEBOOSTER_ENGINE_DEMO)
// ═══════════════════════════════════════════════════════════════════════════════

#ifdef GAMEBOOSTER_ENGINE_DEMO

#include <clocale>
#include <iostream>
#include <iomanip>

static std::wstring FormatBytes(SIZE_T bytes) {
    wchar_t buf[64];
    if (bytes >= 1024 * 1024 * 1024)
        ::StringCchPrintfW(buf, 64, L"%.2f GB", bytes / (1024.0 * 1024 * 1024));
    else if (bytes >= 1024 * 1024)
        ::StringCchPrintfW(buf, 64, L"%.1f MB", bytes / (1024.0 * 1024));
    else
        ::StringCchPrintfW(buf, 64, L"%llu KB", static_cast<unsigned long long>(bytes / 1024));
    return buf;
}

int wmain() {
    std::setlocale(LC_ALL, "");
    std::wcout << L"╔══════════════════════════════════════════╗\n"
               << L"║   GameBooster Process Engine — Demo      ║\n"
               << L"╚══════════════════════════════════════════╝\n\n";

    // ── §1 Scan ───────────────────────────────────────────────────────────────
    std::wcout << L"[1/3] Scanning processes...\n";
    GameBooster::ProcessScanner scanner;
    GameBooster::ProcessScanner::ScanOptions scanOpts;
    scanOpts.minWorkingSetMB = 1; // Skip tiny system workers
    auto procs = scanner.Scan(scanOpts);

    std::wcout << L"      Found " << procs.size() << L" accessible processes.\n\n";

    // Print top-10 by working set
    std::vector<const GameBooster::ProcessInfo*> sorted;
    for (auto& p : procs) sorted.push_back(&p);
    std::sort(sorted.begin(), sorted.end(),
              [](auto* a, auto* b){ return a->workingSetBytes > b->workingSetBytes; });

    std::wcout << L"  Top-10 by Working Set:\n";
    std::wcout << std::left
               << std::setw(8)  << L"  PID"
               << std::setw(30) << L"  Name"
               << std::setw(12) << L"  WorkingSet"
               << std::setw(10) << L"  Session"
               << L"  Elevated\n";
    std::wcout << L"  " << std::wstring(66, L'─') << L"\n";

    int shown = 0;
    for (auto* p : sorted) {
        if (shown++ >= 10) break;
        std::wcout << L"  " << std::setw(6)  << p->pid
                   << L"  " << std::setw(28) << (p->exeName.size() > 28
                                                   ? p->exeName.substr(0,25) + L"..."
                                                   : p->exeName)
                   << L"  " << std::setw(10) << FormatBytes(p->workingSetBytes)
                   << L"  " << std::setw(8)  << p->sessionId
                   << L"  " << (p->isElevated ? L"YES" : L"no") << L"\n";
    }
    std::wcout << L"\n";

    // ── §2 Terminate (DRY RUN) ────────────────────────────────────────────────
    std::wcout << L"[2/3] Evaluating processes for termination (DRY RUN)...\n";
    GameBooster::ProcessTerminator killer;
    GameBooster::ProcessTerminator::TerminationOptions killOpts;
    killOpts.dryRun        = true;  // ← flip to false to actually kill
    killOpts.gracefulFirst = true;
    killOpts.skipSession0  = true;

    auto report = killer.TerminateNonEssential(procs, killOpts);

    std::wcout << L"      Would terminate : " << report.killed.size()  << L" processes\n"
               << L"      Protected       : " << report.skipped.size() << L" processes\n"
               << L"      Estimated RAM   : " << FormatBytes(report.totalRamFreedBytes) << L"\n"
               << L"      Elapsed         : " << report.elapsed.count()  << L" ms\n\n";

    std::wcout << L"  Protected processes (first 15):\n";
    int n = 0;
    for (auto& e : report.skipped) {
        if (n++ >= 15) { std::wcout << L"  ... and " << (report.skipped.size()-15) << L" more\n"; break; }
        std::wcout << L"    [" << std::setw(5) << e.info.pid << L"] "
                   << std::setw(28) << (e.info.exeName.empty() ? L"<unknown>" : e.info.exeName)
                   << L"  ← " << e.info.killBlockReason << L"\n";
    }
    std::wcout << L"\n";

    // ── §3 Memory Optimization ────────────────────────────────────────────────
    std::wcout << L"[3/3] Running memory optimisation...\n";
    GameBooster::MemoryOptimizer memopt;

    if (!memopt.IsElevated()) {
        std::wcout << L"      ⚠  Not running as Administrator.\n"
                   << L"         Working-set trim will work; Standby flush requires elevation.\n\n";
    }

    GameBooster::MemoryOptimizer::OptimizationOptions memOpts;
    memOpts.flushModifiedList = true;
    memOpts.flushStandbyList  = true;
    memOpts.trimWorkingSets   = true;

    auto memReport = memopt.OptimizeAll(procs, memOpts);

    std::wcout << L"      Standby list flushed  : " << (memReport.standbyListFlushed ? L"YES" : L"NO");
    if (!memReport.standbyListFlushed && memReport.standbyFlushError)
        std::wcout << L"  (error 0x" << std::hex << memReport.standbyFlushError << L")";
    std::wcout << std::dec << L"\n";

    std::wcout << L"      Modified list flushed : " << (memReport.modifiedListFlushed ? L"YES" : L"NO") << L"\n"
               << L"      Working sets trimmed  : " << memReport.workingSetsTrimmed
               << L" / " << memReport.workingSetsProcessed << L"\n"
               << L"      Estimated freed       : " << FormatBytes(memReport.estimatedBytesFreed) << L"\n"
               << L"      Elapsed               : " << memReport.elapsed.count() << L" ms\n\n";

    std::wcout << L"Done. Press Enter to exit.\n";
    std::wcin.get();
    return 0;
}

#endif // GAMEBOOSTER_ENGINE_DEMO
