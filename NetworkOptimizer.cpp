/**
 * NetworkOptimizer.cpp
 * ====================
 * Implementation of the Network latency optimization subsystem.
 */

#include "NetworkOptimizer.h"

namespace GameBooster {

bool NetworkOptimizer::IsElevated() const noexcept {
    HANDLE hToken = nullptr;
    if (!::OpenProcessToken(::GetCurrentProcess(), TOKEN_QUERY, &hToken)) return false;
    TOKEN_ELEVATION elev = {};
    DWORD ret = 0;
    bool ok = ::GetTokenInformation(hToken, TokenElevation, &elev, sizeof(elev), &ret) != FALSE;
    ::CloseHandle(hToken);
    return ok && (elev.TokenIsElevated != 0);
}

bool NetworkOptimizer::SetRegistryDword(HKEY hHive, const std::wstring& subKey, const std::wstring& valueName, DWORD data) {
    HKEY hKey = nullptr;
    LSTATUS status = ::RegOpenKeyExW(hHive, subKey.c_str(), 0, KEY_SET_VALUE, &hKey);
    if (status != ERROR_SUCCESS) {
        m_lastError = status;
        return false;
    }

    status = ::RegSetValueExW(hKey, valueName.c_str(), 0, REG_DWORD, reinterpret_cast<const BYTE*>(&data), sizeof(DWORD));
    ::RegCloseKey(hKey);

    if (status != ERROR_SUCCESS) {
        m_lastError = status;
        return false;
    }
    return true;
}

bool NetworkOptimizer::DeleteRegistryValue(HKEY hHive, const std::wstring& subKey, const std::wstring& valueName) {
    HKEY hKey = nullptr;
    LSTATUS status = ::RegOpenKeyExW(hHive, subKey.c_str(), 0, KEY_SET_VALUE, &hKey);
    if (status != ERROR_SUCCESS) return false;

    status = ::RegDeleteValueW(hKey, valueName.c_str());
    ::RegCloseKey(hKey);
    return (status == ERROR_SUCCESS || status == ERROR_FILE_NOT_FOUND);
}

int NetworkOptimizer::OptimizeTcpInterfaces(bool apply) {
    const std::wstring interfacesPath = L"SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces";
    HKEY hInterfacesKey = nullptr;
    
    if (::RegOpenKeyExW(HKEY_LOCAL_MACHINE, interfacesPath.c_str(), 0, KEY_READ | KEY_ENUMERATE_SUB_KEYS, &hInterfacesKey) != ERROR_SUCCESS) {
        return 0;
    }

    DWORD subKeyCount = 0;
    DWORD maxSubKeyLen = 0;
    ::RegQueryInfoKeyW(hInterfacesKey, nullptr, nullptr, nullptr, &subKeyCount, &maxSubKeyLen, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr);

    int optimizedCount = 0;
    std::vector<wchar_t> subKeyNameBuf(maxSubKeyLen + 1, L'\0');

    for (DWORD i = 0; i < subKeyCount; ++i) {
        DWORD nameLen = maxSubKeyLen + 1;
        if (::RegEnumKeyExW(hInterfacesKey, i, subKeyNameBuf.data(), &nameLen, nullptr, nullptr, nullptr, nullptr) == ERROR_SUCCESS) {
            std::wstring interfacePath = interfacesPath + L"\\" + subKeyNameBuf.data();
            
            if (apply) {
                // Apply TCPNoDelay (Disable Nagle's) and TcpAckFrequency (Send ACK immediately)
                bool b1 = SetRegistryDword(HKEY_LOCAL_MACHINE, interfacePath, L"TCPNoDelay", 1);
                bool b2 = SetRegistryDword(HKEY_LOCAL_MACHINE, interfacePath, L"TcpAckFrequency", 1);
                if (b1 || b2) optimizedCount++;
            } else {
                // Revert to Windows defaults (by deleting the custom overrides)
                DeleteRegistryValue(HKEY_LOCAL_MACHINE, interfacePath, L"TCPNoDelay");
                DeleteRegistryValue(HKEY_LOCAL_MACHINE, interfacePath, L"TcpAckFrequency");
                optimizedCount++;
            }
        }
    }
    ::RegCloseKey(hInterfacesKey);
    return optimizedCount;
}

NetworkOptReport NetworkOptimizer::OptimizeNetwork() {
    NetworkOptReport report;
    m_lastError = 0;

    if (!IsElevated()) {
        report.lastErrorCode = ERROR_ACCESS_DENIED;
        return report;
    }

    const std::wstring profilePath = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Multimedia\\SystemProfile";

    // 1. Disable Network Throttling (FFFFFFFF)
    report.throttlingDisabled = SetRegistryDword(HKEY_LOCAL_MACHINE, profilePath, L"NetworkThrottlingIndex", 0xFFFFFFFF);

    // 2. Set System Responsiveness to 0 (Prioritize Games over background services)
    report.responsivenessOptimized = SetRegistryDword(HKEY_LOCAL_MACHINE, profilePath, L"SystemResponsiveness", 0);

    // 3. Apply TCP tweaks to all active network adapters
    report.interfacesOptimized = OptimizeTcpInterfaces(true);

    if (m_lastError != 0) report.lastErrorCode = m_lastError;
    return report;
}

NetworkOptReport NetworkOptimizer::RevertNetwork() {
    NetworkOptReport report;
    m_lastError = 0;

    if (!IsElevated()) return report;

    const std::wstring profilePath = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Multimedia\\SystemProfile";

    // Windows Defaults
    report.throttlingDisabled = SetRegistryDword(HKEY_LOCAL_MACHINE, profilePath, L"NetworkThrottlingIndex", 10); // Default is 10
    report.responsivenessOptimized = SetRegistryDword(HKEY_LOCAL_MACHINE, profilePath, L"SystemResponsiveness", 20); // Default is 20

    // Remove TCP tweaks
    report.interfacesOptimized = OptimizeTcpInterfaces(false);

    return report;
}

} // namespace GameBooster