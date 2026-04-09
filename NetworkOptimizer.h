#pragma once

/**
 * NetworkOptimizer.h
 * ==================
 * Game Booster backend engine — Network and Latency optimization.
 * * Applies deep Windows TCP/IP stack optimizations:
 * 1. NetworkThrottlingIndex (disables multimedia network throttling)
 * 2. SystemResponsiveness (gives games priority over background network tasks)
 * 3. TCPNoDelay & TcpAckFrequency (disables Nagle's algorithm for lower ping)
 */

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX

#include <windows.h>
#include <string>
#include <vector>

namespace GameBooster {

struct NetworkOptReport {
    bool throttlingDisabled = false;
    bool responsivenessOptimized = false;
    int interfacesOptimized = 0;
    DWORD lastErrorCode = 0;
};

class NetworkOptimizer {
public:
    explicit NetworkOptimizer() = default;

    // Applies all latency and packet routing optimizations
    NetworkOptReport OptimizeNetwork();

    // Reverts the optimizations back to Windows defaults
    NetworkOptReport RevertNetwork();

    bool IsElevated() const noexcept;
    DWORD LastError() const noexcept { return m_lastError; }

private:
    mutable DWORD m_lastError = 0;

    bool SetRegistryDword(HKEY hHive, const std::wstring& subKey, const std::wstring& valueName, DWORD data);
    bool DeleteRegistryValue(HKEY hHive, const std::wstring& subKey, const std::wstring& valueName);
    int OptimizeTcpInterfaces(bool apply);
};

} // namespace GameBooster