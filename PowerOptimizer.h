#pragma once

/**
 * PowerOptimizer.h
 * ================
 * Game Booster backend engine — Power Plan Management.
 * Shifts Windows to High Performance mode and reverts it back.
 */

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX

#include <windows.h>
#include <powrprof.h>
#include <string>

namespace GameBooster {

class PowerOptimizer {
public:
    explicit PowerOptimizer() = default;

    // Changes the active power scheme to High Performance
    bool EnableHighPerformance();

    // Reverts the power scheme to the Windows Default (Balanced)
    bool RevertToBalanced();

    DWORD LastError() const noexcept { return m_lastError; }

private:
    mutable DWORD m_lastError = 0;
    
    // GUID for High Performance: 8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c
    // GUID for Balanced: 381b4222-f694-41f0-9685-ff5bb260df2e
};

} // namespace GameBooster