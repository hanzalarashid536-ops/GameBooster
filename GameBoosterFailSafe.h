#pragma once

/**
 * GameBoosterFailSafe.h
 * =====================
 * Fail-safe subsystem for a Game Booster application.
 *
 * Provides three layers of protection before applying any system optimizations:
 *   1. Windows System Restore Point (via COM / SRSetRestorePoint)
 *   2. Registry key export to a .reg file (RegSaveKey / manual serialization)
 *   3. Registry restore from that .reg file
 *
 * Compiler requirements:
 *   - MSVC or Clang-CL targeting Windows 10+
 *   - Link: ole32.lib  oleaut32.lib  wbemuuid.lib  advapi32.lib
 *   - /std:c++17 or later
 *
 * Usage:
 *   GameBooster::FailSafe fs;
 *   fs.CreateRestorePoint(L"GameBooster - Pre-Optimization");
 *   fs.BackupRegistryKey(L"HKLM\\SOFTWARE\\...", L"C:\\Backup\\reg_backup.reg");
 *   // ... apply optimizations ...
 *   fs.RestoreRegistryKey(L"C:\\Backup\\reg_backup.reg");
 */

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX

#include <windows.h>
#include <comdef.h>       // _com_error
#include <wbemidl.h>      // WMI (IWbemServices, IWbemLocator)
#include <objbase.h>      // CoInitializeEx, CoCreateInstance
#include <string>
#include <vector>
#include <filesystem>
#include <stdexcept>
#include <cstdint>

// ─── Link required libraries (pragma comment is MSVC-specific) ────────────────
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")
#pragma comment(lib, "wbemuuid.lib")
#pragma comment(lib, "advapi32.lib")

namespace GameBooster {

// ─── Result type ─────────────────────────────────────────────────────────────

enum class FailSafeResult : uint32_t {
    OK = 0,
    AlreadyInitialized,
    ComInitFailed,
    WmiConnectFailed,
    RestorePointFailed,
    RegistryOpenFailed,
    RegistryBackupFailed,
    RegistryRestoreFailed,
    FileNotFound,
    InvalidArgument,
    AccessDenied,
    UnknownError,
};

inline const wchar_t* ResultToString(FailSafeResult r) noexcept {
    switch (r) {
        case FailSafeResult::OK:                    return L"Success";
        case FailSafeResult::AlreadyInitialized:    return L"COM already initialized";
        case FailSafeResult::ComInitFailed:         return L"COM initialization failed";
        case FailSafeResult::WmiConnectFailed:      return L"WMI connection failed";
        case FailSafeResult::RestorePointFailed:    return L"Restore point creation failed";
        case FailSafeResult::RegistryOpenFailed:    return L"Registry key open failed";
        case FailSafeResult::RegistryBackupFailed:  return L"Registry backup failed";
        case FailSafeResult::RegistryRestoreFailed: return L"Registry restore failed";
        case FailSafeResult::FileNotFound:          return L"Backup file not found";
        case FailSafeResult::InvalidArgument:       return L"Invalid argument supplied";
        case FailSafeResult::AccessDenied:          return L"Access denied (run as Administrator)";
        default:                                    return L"Unknown error";
    }
}

// ─── FailSafe class ───────────────────────────────────────────────────────────

/**
 * Manages pre-optimization safety snapshots.
 *
 * Thread safety: NOT thread-safe. Use one instance per thread, or serialize
 * access externally.  COM is initialized in COINIT_APARTMENTTHREADED mode.
 */
class FailSafe {
public:
    // Initializes COM on construction; uninitializes on destruction.
    explicit FailSafe();
    ~FailSafe() noexcept;

    // Non-copyable, non-movable (owns COM state)
    FailSafe(const FailSafe&)            = delete;
    FailSafe& operator=(const FailSafe&) = delete;
    FailSafe(FailSafe&&)                 = delete;
    FailSafe& operator=(FailSafe&&)      = delete;

    /**
     * CreateRestorePoint
     * ------------------
     * Silently creates a Windows System Restore Point via WMI.
     * Requires the "System Restore" service (srservice) to be running and
     * the process to be elevated (Administrator).
     *
     * @param description  Human-readable label shown in System Restore UI.
     * @return FailSafeResult::OK on success.
     */
    FailSafeResult CreateRestorePoint(const std::wstring& description);

    /**
     * BackupRegistryKey
     * -----------------
     * Exports a registry key and all sub-keys/values to a UTF-16 .reg file.
     * The file can later be merged with regedit.exe or restored via
     * RestoreRegistryKey().
     *
     * Uses RegSaveKey (binary hive) internally for reliability, then converts
     * to human-readable .reg format via RegOpenKeyEx / recursive enumeration
     * so the file is also usable as a manual recovery artifact.
     *
     * @param registryPath  Full path, e.g.
     *   L"HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Multimedia\\SystemProfile"
     * @param backupFilePath  Destination .reg file path.
     * @return FailSafeResult::OK on success.
     */
    FailSafeResult BackupRegistryKey(const std::wstring& registryPath,
                                     const std::wstring& backupFilePath);

    /**
     * RestoreRegistryKey
     * ------------------
     * Restores a registry key from a .reg file previously created by
     * BackupRegistryKey().  Calls RegImportFile internally via
     * RegLoadMUIString / custom import; falls back to silent shell execution
     * of "reg import" for maximum compatibility.
     *
     * @param backupFilePath  Path to a .reg file created by BackupRegistryKey().
     * @return FailSafeResult::OK on success.
     */
    FailSafeResult RestoreRegistryKey(const std::wstring& backupFilePath);

    /** Returns the last Win32 / HRESULT error code for diagnostics. */
    DWORD LastError() const noexcept { return m_lastError; }

private:
    // ── COM helpers ──────────────────────────────────────────────────────────
    HRESULT InitCOM() noexcept;
    HRESULT ConnectWMI(IWbemServices** ppSvc) noexcept;

    // ── Registry helpers ─────────────────────────────────────────────────────
    struct RootKeyInfo {
        HKEY    hive;
        std::wstring subPath;
    };
    static bool ParseRegistryPath(const std::wstring& fullPath, RootKeyInfo& out);

    // Recursive .reg file writer
    static FailSafeResult WriteKeyToRegFile(HANDLE hFile,
                                            HKEY   hKey,
                                            const  std::wstring& currentPath);
    static FailSafeResult WriteValueToRegFile(HANDLE         hFile,
                                              const std::wstring& valueName,
                                              DWORD          type,
                                              const BYTE*    data,
                                              DWORD          dataSize);

    // Writes a UTF-16 string to a HANDLE (opened with FILE_FLAG_WRITE_THROUGH)
    static bool WriteWideString(HANDLE hFile, const std::wstring& s);

    // ── State ────────────────────────────────────────────────────────────────
    bool  m_comInitialized = false;
    DWORD m_lastError      = 0;
};

} // namespace GameBooster
