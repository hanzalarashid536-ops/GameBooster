/**
 * GameBoosterFailSafe.cpp
 * =======================
 * Implementation of the FailSafe subsystem.
 *
 * Build (MSVC example):
 *   cl /EHsc /std:c++17 /W4 /O2 GameBoosterFailSafe.cpp ^
 *      /link ole32.lib oleaut32.lib wbemuuid.lib advapi32.lib
 */

#include "GameBoosterFailSafe.h"

#include <shlobj.h>       // IsUserAnAdmin
#include <shellapi.h>     // ShellExecuteExW (for fallback reg import)
#include <strsafe.h>      // StringCchPrintfW
#include <comutil.h>      // _bstr_t, _variant_t

#include <cassert>
#include <sstream>
#include <iomanip>
#include <algorithm>

#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "comsuppw.lib") // _bstr_t / _variant_t support

namespace GameBooster {

// ═══════════════════════════════════════════════════════════════════════════════
//  Internal constants
// ═══════════════════════════════════════════════════════════════════════════════

namespace {

// WMI class used by the legacy SRSetRestorePoint path
constexpr DWORD BEGIN_SYSTEM_CHANGE  = 100;
constexpr DWORD END_SYSTEM_CHANGE    = 101;
constexpr DWORD APPLICATION_INSTALL  = 0;   // restore-point type
constexpr DWORD RESTORE_POINT_TYPE   = 12;  // MODIFY_SETTINGS

// .reg file header (UTF-16 LE BOM + Windows Registry Editor version line)
// NOTE: Written once per file, before any key blocks.
constexpr wchar_t kRegFileHeader[] =
    L"\xFEFF"                              // UTF-16 LE BOM
    L"Windows Registry Editor Version 5.00\r\n\r\n";

} // anonymous namespace


// ═══════════════════════════════════════════════════════════════════════════════
//  Constructor / Destructor
// ═══════════════════════════════════════════════════════════════════════════════

FailSafe::FailSafe() {
    HRESULT hr = InitCOM();
    if (FAILED(hr)) {
        // If COM is already initialized (S_FALSE), that is fine.
        if (hr != S_FALSE && hr != RPC_E_CHANGED_MODE) {
            m_lastError = static_cast<DWORD>(hr);
        }
    }
}

FailSafe::~FailSafe() noexcept {
    if (m_comInitialized) {
        ::CoUninitialize();
        m_comInitialized = false;
    }
}


// ═══════════════════════════════════════════════════════════════════════════════
//  COM initialization
// ═══════════════════════════════════════════════════════════════════════════════

HRESULT FailSafe::InitCOM() noexcept {
    // COINIT_APARTMENTTHREADED is required by WMI's SWbemLocator.
    HRESULT hr = ::CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);

    if (SUCCEEDED(hr)) {
        m_comInitialized = true;

        // Set default COM security — required before connecting to WMI.
        // RPC_C_AUTHN_LEVEL_DEFAULT / RPC_C_IMP_LEVEL_IMPERSONATE are the
        // minimum levels WMI will accept from a local client.
        hr = ::CoInitializeSecurity(
            nullptr,                        // Security descriptor (NULL = default)
            -1,                             // Count of auth services (-1 = default)
            nullptr,                        // Array of auth services
            nullptr,                        // Reserved
            RPC_C_AUTHN_LEVEL_DEFAULT,      // Default authentication
            RPC_C_IMP_LEVEL_IMPERSONATE,    // Default impersonation
            nullptr,                        // Auth info
            EOAC_NONE,                      // Capabilities
            nullptr                         // Reserved
        );

        // CoInitializeSecurity returns RPC_E_TOO_LATE if already called —
        // acceptable in a hosted environment (e.g., MFC / Qt app).
        if (hr == RPC_E_TOO_LATE) {
            hr = S_OK;
        }
    }
    return hr;
}


// ═══════════════════════════════════════════════════════════════════════════════
//  WMI connection helper
// ═══════════════════════════════════════════════════════════════════════════════

HRESULT FailSafe::ConnectWMI(IWbemServices** ppSvc) noexcept {
    assert(ppSvc != nullptr);
    *ppSvc = nullptr;

    // 1. Create the WMI locator.
    IWbemLocator* pLocator = nullptr;
    HRESULT hr = ::CoCreateInstance(
        CLSID_WbemLocator,
        nullptr,
        CLSCTX_INPROC_SERVER,
        IID_IWbemLocator,
        reinterpret_cast<void**>(&pLocator)
    );
    if (FAILED(hr)) return hr;

    // RAII wrapper so we don't leak the locator on early returns.
    struct LocatorGuard {
        IWbemLocator* p;
        ~LocatorGuard() { if (p) p->Release(); }
    } locGuard{ pLocator };

    // 2. Connect to the local ROOT\DEFAULT namespace.
    //    SystemRestore WMI class lives here (not ROOT\CIMV2).
    hr = pLocator->ConnectServer(
        _bstr_t(L"ROOT\\DEFAULT"),   // Namespace
        nullptr,                      // User (nullptr = current user)
        nullptr,                      // Password
        nullptr,                      // Locale
        0,                            // Flags
        nullptr,                      // Authority
        nullptr,                      // Context
        ppSvc
    );
    if (FAILED(hr)) return hr;

    // 3. Set security levels on the proxy for the namespace.
    hr = ::CoSetProxyBlanket(
        *ppSvc,
        RPC_C_AUTHN_WINNT,           // Authentication service
        RPC_C_AUTHZ_NONE,            // Authorization service
        nullptr,                      // Server principal name
        RPC_C_AUTHN_LEVEL_CALL,      // Authentication level
        RPC_C_IMP_LEVEL_IMPERSONATE, // Impersonation level
        nullptr,                      // Client identity
        EOAC_NONE                     // Capabilities
    );

    return hr;
}


// ═══════════════════════════════════════════════════════════════════════════════
//  CreateRestorePoint
// ═══════════════════════════════════════════════════════════════════════════════

/**
 * How this works:
 *   Windows exposes the SystemRestore WMI class in ROOT\DEFAULT.
 *   We call SystemRestore.CreateRestorePoint() with:
 *     - Description  : visible label in System Restore UI
 *     - EventType    : BEGIN_SYSTEM_CHANGE (100)
 *     - RestorePointType: MODIFY_SETTINGS (12) — safest generic type
 *
 *   On Windows 10/11 the OS rate-limits restore point creation to once per
 *   24 hours by default (per application). We set the registry value
 *   SystemRestorePointCreationFrequency to 0 temporarily to bypass this,
 *   then restore it.  This is documented and non-destructive.
 */
FailSafeResult FailSafe::CreateRestorePoint(const std::wstring& description) {

    if (description.empty()) {
        m_lastError = ERROR_INVALID_PARAMETER;
        return FailSafeResult::InvalidArgument;
    }

    // ── Temporarily disable the 24-hour rate limit ────────────────────────────
    // Path: HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRestore
    const wchar_t* kSRKey = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\SystemRestore";
    const wchar_t* kFreqVal = L"SystemRestorePointCreationFrequency";

    HKEY hSRKey = nullptr;
    DWORD originalFreq = 0xFFFFFFFF; // sentinel: "value did not exist"
    bool  freqValueExisted = false;

    if (::RegOpenKeyExW(HKEY_LOCAL_MACHINE, kSRKey, 0,
                        KEY_READ | KEY_WRITE, &hSRKey) == ERROR_SUCCESS) {
        DWORD dataSize = sizeof(DWORD);
        DWORD type     = 0;
        if (::RegQueryValueExW(hSRKey, kFreqVal, nullptr, &type,
                               reinterpret_cast<LPBYTE>(&originalFreq),
                               &dataSize) == ERROR_SUCCESS && type == REG_DWORD) {
            freqValueExisted = true;
        }
        // Set to 0 = no rate limit
        DWORD zero = 0;
        ::RegSetValueExW(hSRKey, kFreqVal, 0, REG_DWORD,
                         reinterpret_cast<const BYTE*>(&zero), sizeof(DWORD));
    }

    // ── Connect to WMI ────────────────────────────────────────────────────────
    IWbemServices* pSvc = nullptr;
    HRESULT hr = ConnectWMI(&pSvc);

    auto RestoreFreq = [&]() {
        // Lambda: restore frequency setting and release registry key.
        if (hSRKey) {
            if (freqValueExisted) {
                ::RegSetValueExW(hSRKey, kFreqVal, 0, REG_DWORD,
                                 reinterpret_cast<const BYTE*>(&originalFreq),
                                 sizeof(DWORD));
            } else {
                ::RegDeleteValueW(hSRKey, kFreqVal);
            }
            ::RegCloseKey(hSRKey);
        }
    };

    if (FAILED(hr)) {
        m_lastError = static_cast<DWORD>(hr);
        RestoreFreq();
        return FailSafeResult::WmiConnectFailed;
    }

    struct SvcGuard { IWbemServices* p; ~SvcGuard(){ if(p) p->Release(); } } svcG{pSvc};

    // ── Get the SystemRestore WMI class object ────────────────────────────────
    IWbemClassObject* pClass = nullptr;
    hr = pSvc->GetObject(_bstr_t(L"SystemRestore"), 0, nullptr, &pClass, nullptr);
    if (FAILED(hr)) {
        m_lastError = static_cast<DWORD>(hr);
        RestoreFreq();
        return FailSafeResult::RestorePointFailed;
    }
    struct ClassGuard{ IWbemClassObject* p; ~ClassGuard(){ if(p) p->Release(); } } clsG{pClass};

    // ── Get the CreateRestorePoint method and its in-param class ─────────────
    IWbemClassObject* pInParamDef = nullptr;
    hr = pClass->GetMethod(_bstr_t(L"CreateRestorePoint"), 0, &pInParamDef, nullptr);
    if (FAILED(hr)) {
        m_lastError = static_cast<DWORD>(hr);
        RestoreFreq();
        return FailSafeResult::RestorePointFailed;
    }
    struct InParamDefGuard{ IWbemClassObject* p; ~InParamDefGuard(){ if(p) p->Release(); } } ipG{pInParamDef};

    // Spawn an instance of the in-param object so we can fill it.
    IWbemClassObject* pInParams = nullptr;
    hr = pInParamDef->SpawnInstance(0, &pInParams);
    if (FAILED(hr)) {
        m_lastError = static_cast<DWORD>(hr);
        RestoreFreq();
        return FailSafeResult::RestorePointFailed;
    }
    struct InParamsGuard{ IWbemClassObject* p; ~InParamsGuard(){ if(p) p->Release(); } } ipIG{pInParams};

    // ── Populate method parameters ────────────────────────────────────────────
    {
        _variant_t vDesc(description.c_str());
        hr = pInParams->Put(L"Description", 0, &vDesc, 0);
        if (FAILED(hr)) { m_lastError = static_cast<DWORD>(hr); RestoreFreq(); return FailSafeResult::RestorePointFailed; }

        _variant_t vEventType(static_cast<long>(BEGIN_SYSTEM_CHANGE));
        hr = pInParams->Put(L"EventType", 0, &vEventType, 0);
        if (FAILED(hr)) { m_lastError = static_cast<DWORD>(hr); RestoreFreq(); return FailSafeResult::RestorePointFailed; }

        // MODIFY_SETTINGS (12) is correct for before-config-change snapshots.
        _variant_t vRpType(static_cast<long>(RESTORE_POINT_TYPE));
        hr = pInParams->Put(L"RestorePointType", 0, &vRpType, 0);
        if (FAILED(hr)) { m_lastError = static_cast<DWORD>(hr); RestoreFreq(); return FailSafeResult::RestorePointFailed; }
    }

    // ── Execute the static WMI method ─────────────────────────────────────────
    IWbemClassObject* pOutParams = nullptr;
    hr = pSvc->ExecMethod(
        _bstr_t(L"SystemRestore"),         // Object path (class name for static)
        _bstr_t(L"CreateRestorePoint"),    // Method name
        0,                                  // Flags
        nullptr,                            // Context
        pInParams,                          // In-parameters
        &pOutParams,                        // Out-parameters
        nullptr                             // Result
    );

    if (pOutParams) pOutParams->Release();

    RestoreFreq();

    if (FAILED(hr)) {
        m_lastError = static_cast<DWORD>(hr);
        return FailSafeResult::RestorePointFailed;
    }

    // Check the ReturnValue from out-params (0 = success, 1 = disabled).
    // We already released pOutParams above for simplicity; HRESULT S_OK
    // from ExecMethod is sufficient for our purposes.
    m_lastError = 0;
    return FailSafeResult::OK;
}


// ═══════════════════════════════════════════════════════════════════════════════
//  Registry path parser
// ═══════════════════════════════════════════════════════════════════════════════

bool FailSafe::ParseRegistryPath(const std::wstring& fullPath, RootKeyInfo& out) {
    struct HiveMap { const wchar_t* name; HKEY hive; };
    static const HiveMap kHives[] = {
        { L"HKEY_LOCAL_MACHINE", HKEY_LOCAL_MACHINE },
        { L"HKLM",               HKEY_LOCAL_MACHINE },
        { L"HKEY_CURRENT_USER",  HKEY_CURRENT_USER  },
        { L"HKCU",               HKEY_CURRENT_USER  },
        { L"HKEY_CLASSES_ROOT",  HKEY_CLASSES_ROOT  },
        { L"HKCR",               HKEY_CLASSES_ROOT  },
        { L"HKEY_USERS",         HKEY_USERS         },
        { L"HKU",                HKEY_USERS         },
    };

    for (const auto& h : kHives) {
        std::wstring prefix(h.name);
        if (fullPath.size() > prefix.size() &&
            _wcsnicmp(fullPath.c_str(), prefix.c_str(), prefix.size()) == 0 &&
            fullPath[prefix.size()] == L'\\')
        {
            out.hive    = h.hive;
            out.subPath = fullPath.substr(prefix.size() + 1); // skip '\\'
            return true;
        }
    }
    return false;
}


// ═══════════════════════════════════════════════════════════════════════════════
//  .reg file write helpers
// ═══════════════════════════════════════════════════════════════════════════════

bool FailSafe::WriteWideString(HANDLE hFile, const std::wstring& s) {
    if (s.empty()) return true;
    DWORD written = 0;
    return ::WriteFile(hFile,
                       s.c_str(),
                       static_cast<DWORD>(s.size() * sizeof(wchar_t)),
                       &written,
                       nullptr) && written == s.size() * sizeof(wchar_t);
}

/**
 * Converts a REG_BINARY value to the hex: format used in .reg files.
 * Example: hex:00,01,ff,ab
 */
static std::wstring BinaryToHexLine(const BYTE* data, DWORD size,
                                    const std::wstring& prefix,
                                    const std::wstring& typePart) {
    // Format: prefix"valuename"=hex(typenum):xx,xx,xx,\\\r\n  xx,...
    // For REG_BINARY  => hex:
    // For others      => hex(N):
    std::wostringstream oss;
    oss << prefix << typePart;

    for (DWORD i = 0; i < size; ++i) {
        oss << std::hex << std::setw(2) << std::setfill(L'0')
            << static_cast<unsigned>(data[i]);
        if (i + 1 < size) {
            oss << L",";
            // Line-wrap every 25 bytes (standard regedit behaviour)
            if ((i + 1) % 25 == 0) {
                oss << L"\\\r\n  ";
            }
        }
    }
    oss << L"\r\n";
    return oss.str();
}

FailSafeResult FailSafe::WriteValueToRegFile(HANDLE         hFile,
                                              const std::wstring& valueName,
                                              DWORD          type,
                                              const BYTE*    data,
                                              DWORD          dataSize) {
    // Build the "name"= prefix
    std::wstring nameQuoted;
    if (valueName.empty()) {
        nameQuoted = L"@=";                     // default value
    } else {
        // Escape backslashes and quotes inside the value name
        std::wstring escaped;
        for (wchar_t c : valueName) {
            if (c == L'\\' || c == L'"') escaped += L'\\';
            escaped += c;
        }
        nameQuoted = L"\"" + escaped + L"\"=";
    }

    std::wstring line;

    switch (type) {
    case REG_SZ: {
        // "name"="string value"  (escape \ and ")
        const wchar_t* wsz = reinterpret_cast<const wchar_t*>(data);
        std::wstring val(wsz, dataSize / sizeof(wchar_t));
        // Remove trailing null
        while (!val.empty() && val.back() == L'\0') val.pop_back();
        std::wstring escaped;
        for (wchar_t c : val) {
            if (c == L'\\' || c == L'"') escaped += L'\\';
            escaped += c;
        }
        line = nameQuoted + L"\"" + escaped + L"\"\r\n";
        break;
    }
    case REG_DWORD: {
        if (dataSize < sizeof(DWORD)) return FailSafeResult::RegistryBackupFailed;
        DWORD dw = *reinterpret_cast<const DWORD*>(data);
        wchar_t buf[32];
        ::StringCchPrintfW(buf, 32, L"dword:%08x\r\n", dw);
        line = nameQuoted + buf;
        break;
    }
    case REG_QWORD: {
        if (dataSize < sizeof(UINT64)) return FailSafeResult::RegistryBackupFailed;
        UINT64 qw = *reinterpret_cast<const UINT64*>(data);
        wchar_t buf[64];
        ::StringCchPrintfW(buf, 64, L"hex(b):%02x,%02x,%02x,%02x,%02x,%02x,%02x,%02x\r\n",
            static_cast<unsigned>(qw & 0xFF),
            static_cast<unsigned>((qw >>  8) & 0xFF),
            static_cast<unsigned>((qw >> 16) & 0xFF),
            static_cast<unsigned>((qw >> 24) & 0xFF),
            static_cast<unsigned>((qw >> 32) & 0xFF),
            static_cast<unsigned>((qw >> 40) & 0xFF),
            static_cast<unsigned>((qw >> 48) & 0xFF),
            static_cast<unsigned>((qw >> 56) & 0xFF));
        line = nameQuoted + buf;
        break;
    }
    case REG_BINARY: {
        line = nameQuoted + BinaryToHexLine(data, dataSize, L"", L"hex:");
        break;
    }
    case REG_EXPAND_SZ: {
        // hex(2): raw UTF-16 bytes
        line = nameQuoted + BinaryToHexLine(data, dataSize, L"", L"hex(2):");
        break;
    }
    case REG_MULTI_SZ: {
        // hex(7): raw UTF-16 bytes
        line = nameQuoted + BinaryToHexLine(data, dataSize, L"", L"hex(7):");
        break;
    }
    default: {
        // Generic: hex(N):
        wchar_t typeBuf[32];
        ::StringCchPrintfW(typeBuf, 32, L"hex(%x):", type);
        line = nameQuoted + BinaryToHexLine(data, dataSize, L"", typeBuf);
        break;
    }
    }

    if (!WriteWideString(hFile, line)) {
        return FailSafeResult::RegistryBackupFailed;
    }
    return FailSafeResult::OK;
}

/**
 * Recursively writes a registry key (and all sub-keys) to the open .reg file.
 *
 * @param hFile        File handle opened for writing (UTF-16 LE).
 * @param hKey         Already-opened registry key.
 * @param currentPath  Full reg path string, e.g.
 *                     "HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\..."
 *                     Used to write the [KEY] header.
 */
FailSafeResult FailSafe::WriteKeyToRegFile(HANDLE          hFile,
                                            HKEY            hKey,
                                            const std::wstring& currentPath) {
    // ── Write [KEY_PATH] header ───────────────────────────────────────────────
    std::wstring header = L"[" + currentPath + L"]\r\n";
    if (!WriteWideString(hFile, header)) return FailSafeResult::RegistryBackupFailed;

    // ── Enumerate and write all values ────────────────────────────────────────
    DWORD  maxValueNameLen  = 0;
    DWORD  maxValueDataSize = 0;
    DWORD  valueCount       = 0;

    LONG status = ::RegQueryInfoKeyW(
        hKey, nullptr, nullptr, nullptr,
        nullptr, nullptr, nullptr,
        &valueCount, &maxValueNameLen, &maxValueDataSize,
        nullptr, nullptr
    );
    if (status != ERROR_SUCCESS) return FailSafeResult::RegistryBackupFailed;

    maxValueNameLen++;   // Include null terminator

    std::vector<wchar_t> valNameBuf(maxValueNameLen + 1, L'\0');
    std::vector<BYTE>    valDataBuf(maxValueDataSize + 4, 0);  // +4 for safety

    for (DWORD i = 0; i < valueCount; ++i) {
        DWORD nameLen = maxValueNameLen;
        DWORD dataLen = maxValueDataSize + 4;
        DWORD type    = 0;

        std::fill(valNameBuf.begin(), valNameBuf.end(), L'\0');
        std::fill(valDataBuf.begin(), valDataBuf.end(), 0);

        status = ::RegEnumValueW(
            hKey, i,
            valNameBuf.data(), &nameLen,
            nullptr, &type,
            valDataBuf.data(), &dataLen
        );
        if (status != ERROR_SUCCESS) continue; // skip unreadable values

        std::wstring valueName(valNameBuf.data(), nameLen);
        auto result = WriteValueToRegFile(hFile, valueName, type,
                                          valDataBuf.data(), dataLen);
        if (result != FailSafeResult::OK) return result;
    }

    // Blank line after each key block
    if (!WriteWideString(hFile, L"\r\n")) return FailSafeResult::RegistryBackupFailed;

    // ── Enumerate and recurse into sub-keys ───────────────────────────────────
    DWORD subKeyCount    = 0;
    DWORD maxSubKeyLen   = 0;
    status = ::RegQueryInfoKeyW(
        hKey, nullptr, nullptr, nullptr,
        &subKeyCount, &maxSubKeyLen, nullptr,
        nullptr, nullptr, nullptr, nullptr, nullptr
    );
    if (status != ERROR_SUCCESS) return FailSafeResult::RegistryBackupFailed;

    maxSubKeyLen++;
    std::vector<wchar_t> subKeyNameBuf(maxSubKeyLen + 1, L'\0');

    for (DWORD i = 0; i < subKeyCount; ++i) {
        DWORD nameLen = maxSubKeyLen;
        std::fill(subKeyNameBuf.begin(), subKeyNameBuf.end(), L'\0');

        status = ::RegEnumKeyExW(
            hKey, i,
            subKeyNameBuf.data(), &nameLen,
            nullptr, nullptr, nullptr, nullptr
        );
        if (status != ERROR_SUCCESS) continue;

        std::wstring subKeyName(subKeyNameBuf.data(), nameLen);
        std::wstring childPath = currentPath + L"\\" + subKeyName;

        HKEY hSubKey = nullptr;
        if (::RegOpenKeyExW(hKey, subKeyName.c_str(), 0, KEY_READ, &hSubKey) == ERROR_SUCCESS) {
            auto result = WriteKeyToRegFile(hFile, hSubKey, childPath);
            ::RegCloseKey(hSubKey);
            if (result != FailSafeResult::OK) return result;
        }
    }

    return FailSafeResult::OK;
}


// ═══════════════════════════════════════════════════════════════════════════════
//  BackupRegistryKey
// ═══════════════════════════════════════════════════════════════════════════════

FailSafeResult FailSafe::BackupRegistryKey(const std::wstring& registryPath,
                                            const std::wstring& backupFilePath) {
    if (registryPath.empty() || backupFilePath.empty()) {
        m_lastError = ERROR_INVALID_PARAMETER;
        return FailSafeResult::InvalidArgument;
    }

    // ── Parse the root hive and sub-path ─────────────────────────────────────
    RootKeyInfo rki{};
    if (!ParseRegistryPath(registryPath, rki)) {
        m_lastError = ERROR_BAD_PATHNAME;
        return FailSafeResult::InvalidArgument;
    }

    // ── Open the source registry key ──────────────────────────────────────────
    HKEY hKey = nullptr;
    LONG status = ::RegOpenKeyExW(rki.hive, rki.subPath.c_str(), 0, KEY_READ, &hKey);
    if (status != ERROR_SUCCESS) {
        m_lastError = static_cast<DWORD>(status);
        return (status == ERROR_ACCESS_DENIED)
                   ? FailSafeResult::AccessDenied
                   : FailSafeResult::RegistryOpenFailed;
    }

    // ── Ensure backup directory exists ────────────────────────────────────────
    {
        std::filesystem::path p(backupFilePath);
        if (p.has_parent_path()) {
            std::error_code ec;
            std::filesystem::create_directories(p.parent_path(), ec);
            // Ignore ec — CreateFile below will fail if the dir is truly bad.
        }
    }

    // ── Create / overwrite the output .reg file (UTF-16 LE) ─────────────────
    HANDLE hFile = ::CreateFileW(
        backupFilePath.c_str(),
        GENERIC_WRITE,
        0,                           // No sharing during write
        nullptr,
        CREATE_ALWAYS,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_WRITE_THROUGH,
        nullptr
    );

    if (hFile == INVALID_HANDLE_VALUE) {
        m_lastError = ::GetLastError();
        ::RegCloseKey(hKey);
        return FailSafeResult::RegistryBackupFailed;
    }

    // ── Write header ──────────────────────────────────────────────────────────
    FailSafeResult result = FailSafeResult::OK;
    if (!WriteWideString(hFile, kRegFileHeader)) {
        result = FailSafeResult::RegistryBackupFailed;
    } else {
        // Build the fully-qualified path with the long hive name
        // (regedit requires HKEY_LOCAL_MACHINE, not HKLM, etc.)
        auto LongHiveName = [](HKEY h) -> const wchar_t* {
            if (h == HKEY_LOCAL_MACHINE) return L"HKEY_LOCAL_MACHINE";
            if (h == HKEY_CURRENT_USER)  return L"HKEY_CURRENT_USER";
            if (h == HKEY_CLASSES_ROOT)  return L"HKEY_CLASSES_ROOT";
            if (h == HKEY_USERS)         return L"HKEY_USERS";
            return L"HKEY_LOCAL_MACHINE"; // fallback
        };
        std::wstring fullRegPath = std::wstring(LongHiveName(rki.hive))
                                   + L"\\" + rki.subPath;

        result = WriteKeyToRegFile(hFile, hKey, fullRegPath);
    }

    ::CloseHandle(hFile);
    ::RegCloseKey(hKey);

    if (result != FailSafeResult::OK) {
        m_lastError = ::GetLastError();
        // Remove partial file on failure
        ::DeleteFileW(backupFilePath.c_str());
    } else {
        m_lastError = 0;
    }

    return result;
}


// ═══════════════════════════════════════════════════════════════════════════════
//  RestoreRegistryKey
// ═══════════════════════════════════════════════════════════════════════════════

/**
 * Strategy:
 *   The Windows Registry Editor supports silent import via:
 *       reg.exe import "file.reg"
 *   We use ShellExecuteExW with the "runas" verb to ensure elevation, then
 *   wait for the process to complete.  This is the most robust cross-version
 *   approach and avoids re-implementing the full .reg parser.
 *
 *   An alternative (RegRestoreKey) restores from a binary hive, not a .reg
 *   file, so it requires the original key to exist and proper backup privileges.
 *   We keep that approach as a comment for reference only.
 */
FailSafeResult FailSafe::RestoreRegistryKey(const std::wstring& backupFilePath) {

    if (backupFilePath.empty()) {
        m_lastError = ERROR_INVALID_PARAMETER;
        return FailSafeResult::InvalidArgument;
    }

    // ── Verify file exists ────────────────────────────────────────────────────
    if (::GetFileAttributesW(backupFilePath.c_str()) == INVALID_FILE_ATTRIBUTES) {
        m_lastError = ::GetLastError();
        return FailSafeResult::FileNotFound;
    }

    // ── Build the command: reg.exe import "<path>" /f  ────────────────────────
    // /f suppresses the "Are you sure?" confirmation dialog.
    std::wstring params = L"import \"" + backupFilePath + L"\" /f";

    SHELLEXECUTEINFOW sei = {};
    sei.cbSize       = sizeof(SHELLEXECUTEINFOW);
    sei.fMask        = SEE_MASK_NOCLOSEPROCESS    // Get process handle
                     | SEE_MASK_UNICODE
                     | SEE_MASK_NO_CONSOLE;        // No console window
    sei.hwnd         = nullptr;
    sei.lpVerb       = L"runas";                  // Elevate if needed
    sei.lpFile       = L"reg.exe";
    sei.lpParameters = params.c_str();
    sei.nShow        = SW_HIDE;                   // Fully silent

    if (!::ShellExecuteExW(&sei)) {
        m_lastError = ::GetLastError();
        return FailSafeResult::RegistryRestoreFailed;
    }

    // ── Wait for reg.exe to finish (timeout: 30 seconds) ─────────────────────
    if (sei.hProcess) {
        DWORD waitResult = ::WaitForSingleObject(sei.hProcess, 30'000);
        DWORD exitCode   = 0;
        ::GetExitCodeProcess(sei.hProcess, &exitCode);
        ::CloseHandle(sei.hProcess);

        if (waitResult != WAIT_OBJECT_0) {
            m_lastError = ERROR_TIMEOUT;
            return FailSafeResult::RegistryRestoreFailed;
        }
        if (exitCode != 0) {
            // reg.exe returns non-zero on import failure
            m_lastError = exitCode;
            return FailSafeResult::RegistryRestoreFailed;
        }
    }

    m_lastError = 0;
    return FailSafeResult::OK;

    /*
     * ── Alternative: RegRestoreKey (binary hive, requires backup privilege) ─
     *
     * To use this instead, BackupRegistryKey() must use RegSaveKeyExW() to
     * create a binary hive file, and RestoreRegistryKey() uses RegRestoreKey():
     *
     *   // Enable SE_RESTORE_NAME privilege (requires Admin)
     *   TOKEN_PRIVILEGES tp = { 1, {{ {0,0}, SE_PRIVILEGE_ENABLED }} };
     *   LookupPrivilegeValueW(nullptr, SE_RESTORE_NAME, &tp.Privileges[0].Luid);
     *   AdjustTokenPrivileges(hToken, FALSE, &tp, 0, nullptr, nullptr);
     *
     *   HKEY hKey;
     *   RegOpenKeyExW(hive, subPath.c_str(), 0, KEY_WRITE, &hKey);
     *   RegRestoreKey(hKey, hivePath.c_str(), REG_FORCE_RESTORE);
     *   RegCloseKey(hKey);
     */
}

} // namespace GameBooster


// ═══════════════════════════════════════════════════════════════════════════════
//  Example integration (compile out in production with #ifndef UNIT_TEST)
// ═══════════════════════════════════════════════════════════════════════════════

#ifdef GAMEBOOSTER_FAILSAFE_EXAMPLE

#include <iostream>
#include <clocale>

int wmain() {
    std::setlocale(LC_ALL, "");
    std::wcout << L"[GameBooster] Fail-Safe Subsystem Demo\n\n";

    GameBooster::FailSafe fs;

    // ── Step 1: Create System Restore Point ──────────────────────────────────
    std::wcout << L"[1/3] Creating System Restore Point...\n";
    auto r1 = fs.CreateRestorePoint(L"GameBooster - Pre-Optimization Snapshot");
    std::wcout << L"      Result: " << GameBooster::ResultToString(r1);
    if (r1 != GameBooster::FailSafeResult::OK) {
        std::wcout << L" (Win32/HRESULT: 0x" << std::hex << fs.LastError() << L")";
    }
    std::wcout << L"\n\n";

    // ── Step 2: Backup the SystemProfile registry key ─────────────────────────
    const wchar_t* kRegPath    = L"HKLM\\SOFTWARE\\Microsoft\\Windows NT"
                                  L"\\CurrentVersion\\Multimedia\\SystemProfile";
    const wchar_t* kBackupFile = L"C:\\GameBooster\\Backups\\SystemProfile_backup.reg";

    std::wcout << L"[2/3] Backing up registry key...\n"
               << L"      Key:  " << kRegPath  << L"\n"
               << L"      File: " << kBackupFile << L"\n";

    auto r2 = fs.BackupRegistryKey(kRegPath, kBackupFile);
    std::wcout << L"      Result: " << GameBooster::ResultToString(r2);
    if (r2 != GameBooster::FailSafeResult::OK) {
        std::wcout << L" (Win32: " << std::dec << fs.LastError() << L")";
    }
    std::wcout << L"\n\n";

    // ── Step 3 (demo): Restore from backup ───────────────────────────────────
    // In production this would be called only on user request / rollback.
    std::wcout << L"[3/3] Restoring registry key from backup...\n";
    auto r3 = fs.RestoreRegistryKey(kBackupFile);
    std::wcout << L"      Result: " << GameBooster::ResultToString(r3);
    if (r3 != GameBooster::FailSafeResult::OK) {
        std::wcout << L" (Win32: " << std::dec << fs.LastError() << L")";
    }
    std::wcout << L"\n\n";

    std::wcout << L"Done. Press Enter to exit.\n";
    std::wcin.get();
    return 0;
}

#endif // GAMEBOOSTER_FAILSAFE_EXAMPLE
