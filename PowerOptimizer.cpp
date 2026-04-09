/**
 * PowerOptimizer.cpp
 * ==================
 * Implementation of the Power Plan optimization subsystem.
 */

#include "PowerOptimizer.h"
#include <iostream>

namespace GameBooster {

bool PowerOptimizer::EnableHighPerformance() {
    m_lastError = 0;

    // Standard Windows GUID for High Performance Mode
    GUID highPerfGuid = { 0x8c5e7fda, 0xe8bf, 0x4a96, { 0x9a, 0x85, 0xa6, 0xe2, 0x3a, 0x8c, 0x63, 0x5c } };
    
    // CORRECTED: PowerSetActiveScheme instead of PowerWriteActiveScheme
    DWORD result = PowerSetActiveScheme(NULL, &highPerfGuid);
    
    if (result != ERROR_SUCCESS) {
        m_lastError = result;
        return false;
    }
    return true;
}

bool PowerOptimizer::RevertToBalanced() {
    m_lastError = 0;

    // Standard Windows GUID for Balanced Mode (Default)
    GUID balancedGuid = { 0x381b4222, 0xf694, 0x41f0, { 0x96, 0x85, 0xff, 0x5b, 0xb2, 0x60, 0xdf, 0x2e } };
    
    // CORRECTED: PowerSetActiveScheme instead of PowerWriteActiveScheme
    DWORD result = PowerSetActiveScheme(NULL, &balancedGuid);
    
    if (result != ERROR_SUCCESS) {
        m_lastError = result;
        return false;
    }
    return true;
}

} // namespace GameBooster