#define WIN32_LEAN_AND_MEAN
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <cstdlib> // Needed for the system restore command
#include <windows.h>
#include <iostream>
#include <string>
#include <vector>
#include <unordered_set>
#include <shellapi.h>
#include <algorithm> 

#include "PowerOptimizer.h"
#include "GameBoosterFailSafe.h"
#include "ProcessEngine.h"
#include "NetworkOptimizer.h"

std::string WStringToString(const std::wstring& wstr) {
    if (wstr.empty()) return std::string();
    int size_needed = WideCharToMultiByte(CP_UTF8, 0, &wstr[0], (int)wstr.size(), NULL, 0, NULL, NULL);
    std::string strTo(size_needed, 0);
    WideCharToMultiByte(CP_UTF8, 0, &wstr[0], (int)wstr.size(), &strTo[0], size_needed, NULL, NULL);
    return strTo;
}

// ==========================================
// NEW: GPU Registry Injector
// ==========================================
void ForceHighPerformanceGPU(const std::wstring& gamePath) {
    HKEY hKey;
    std::wstring registryPath = L"Software\\Microsoft\\DirectX\\UserGpuPreferences";
    
    // Open or create the DirectX GPU Preferences registry key
    if (RegCreateKeyExW(HKEY_CURRENT_USER, registryPath.c_str(), 0, NULL, 
                        REG_OPTION_NON_VOLATILE, KEY_WRITE, NULL, &hKey, NULL) == ERROR_SUCCESS) {
        
        // GpuPreference=2 tells Windows to force maximum dedicated GPU power
        std::wstring preference = L"GpuPreference=2;";
        RegSetValueExW(hKey, gamePath.c_str(), 0, REG_SZ, 
                       (BYTE*)preference.c_str(), (preference.size() + 1) * sizeof(wchar_t));
        RegCloseKey(hKey);
    }
}

int wmain(int argc, wchar_t* argv[]) {
    SetConsoleOutputCP(CP_UTF8);
    if (argc < 2) return 1;

    std::wstring command = argv[1];

    if (command == L"scan") {
        GameBooster::ProcessScanner scanner;
        auto procs = scanner.Scan(GameBooster::ProcessScanner::ScanOptions{});
        GameBooster::ProcessTerminator terminator;
        GameBooster::ProcessTerminator::TerminationOptions termOpts;

        std::cout << "[\n";
        bool first = true;
        for (auto& p : procs) {
            terminator.Evaluate(p, termOpts); 

            std::wstring lowerName = p.exeName;
            for (auto& c : lowerName) c = towlower(c);

            // The NEW Immunity Shield (VS Code has been removed!)
            if (lowerName.find(L"node") != std::wstring::npos || 
                lowerName.find(L"powershell") != std::wstring::npos || lowerName.find(L"cmd") != std::wstring::npos ||
                lowerName.find(L"terminal") != std::wstring::npos || lowerName.find(L"gamebooster") != std::wstring::npos || 
                lowerName.find(L"msmpeng") != std::wstring::npos || lowerName.find(L"security") != std::wstring::npos || 
                lowerName.find(L"sechealth") != std::wstring::npos || lowerName.find(L"smartscreen") != std::wstring::npos ||
                lowerName.find(L"webview") != std::wstring::npos || lowerName.find(L"explorer") != std::wstring::npos || 
                lowerName.find(L"cargo") != std::wstring::npos || lowerName.find(L"rust") != std::wstring::npos) {           
                
                p.isSafeToKill = false; 
            }

            if (p.isSafeToKill && !p.exeName.empty()) {
                if (!first) std::cout << ",\n";
                std::cout << "  {\"pid\":" << p.pid << ",\"name\":\"" << WStringToString(p.exeName) << "\",\"ram\":" << p.workingSetBytes << "}";
                first = false;
            }
        }
        std::cout << "\n]\n";
    } 
    else if (command == L"monitor") {
        MEMORYSTATUSEX memInfo;
        memInfo.dwLength = sizeof(MEMORYSTATUSEX);
        GlobalMemoryStatusEx(&memInfo);
        
        DWORDLONG totalPhysMem = memInfo.ullTotalPhys;
        DWORDLONG physMemUsed = memInfo.ullTotalPhys - memInfo.ullAvailPhys;
        double percent = ((double)physMemUsed / (double)totalPhysMem) * 100.0;
        
        std::cout << "{\"ram_percent\":" << percent 
                  << ", \"used_mb\":" << (physMemUsed / 1024 / 1024) 
                  << ", \"total_mb\":" << (totalPhysMem / 1024 / 1024) << "}" << std::endl;
    }
    // ==========================================
    // NEW: COMMAND 4 - THE RAM CACHE FLUSHER
    // ==========================================
    else if (command == L"flush") {
        DWORD aProcesses[1024], cbNeeded, cProcesses;
        
        // Get a list of every single process running on the PC
        if (EnumProcesses(aProcesses, sizeof(aProcesses), &cbNeeded)) {
            cProcesses = cbNeeded / sizeof(DWORD);
            
            for (unsigned int i = 0; i < cProcesses; i++) {
                if (aProcesses[i] != 0) {
                    // Open the process with permission to change its memory quota
                    HANDLE hProcess = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_SET_QUOTA, FALSE, aProcesses[i]);
                    if (hProcess) {
                        // Force the app to dump all its idle RAM back to Windows
                        EmptyWorkingSet(hProcess);
                        CloseHandle(hProcess);
                    }
                }
            }
        }
        std::cout << "SUCCESS: RAM Cache Flushed" << std::endl;
    }
    else if (command == L"boost") {
        // Now expecting 6 arguments: boost <path> <network> <power> <gpu_force> <pids...>
        if (argc < 6) {
            std::cout << "ERROR: Missing configuration arguments.\n";
            return 1;
        }

        std::wstring gamePath = argv[2];
        bool doNetwork = (std::wstring(argv[3]) == L"1"); 
        bool doPower = (std::wstring(argv[4]) == L"1");   
        bool doGpuForce = (std::wstring(argv[5]) == L"1"); // THE NEW GPU FLAG

        // 1. Inject GPU Preference into Windows Registry
        if (doGpuForce) {
            ForceHighPerformanceGPU(gamePath);
        }

        std::unordered_set<DWORD> pidsToKill;
        for (int i = 6; i < argc; ++i) { // PIDs now start at index 6
            pidsToKill.insert(std::stoi(argv[i]));
        }

        GameBooster::ProcessScanner scanner;
        auto procs = scanner.Scan(GameBooster::ProcessScanner::ScanOptions{});
        std::vector<GameBooster::ProcessInfo> toKill;
        
        for (const auto& p : procs) {
            // THE FIX: Trust the PIDs sent by the JavaScript UI!
            if (pidsToKill.count(p.pid)) {
                toKill.push_back(p);
            }
        }

        // 2. Kill Background Apps
        GameBooster::ProcessTerminator killer;
        GameBooster::ProcessTerminator::TerminationOptions killOpts;
        killOpts.dryRun = false; 
        killer.TerminateNonEssential(toKill, killOpts);

        // 3. Optimize System Systems
        if (doNetwork) GameBooster::NetworkOptimizer().OptimizeNetwork();
        if (doPower) GameBooster::PowerOptimizer().EnableHighPerformance();

        // 4. Launch the Game
        std::wstring workDir = gamePath;
        size_t pos = workDir.find_last_of(L"\\/");
        if(pos != std::wstring::npos) workDir = workDir.substr(0, pos);

        SHELLEXECUTEINFOW sei = { sizeof(sei) };
        sei.fMask = SEE_MASK_NOCLOSEPROCESS;
        sei.hwnd = NULL;
        sei.lpVerb = L"open";
        sei.lpFile = gamePath.c_str();
        sei.lpParameters = L"";
        sei.lpDirectory = workDir.c_str();
        sei.nShow = SW_SHOWNORMAL;

        if (ShellExecuteExW(&sei)) {
            std::cout << "SUCCESS: Apps Killed, System Boosted, Game Launched\n";

            // ==========================================
            // NEW: AUTO-RESTORE (THE UN-BOOSTER)
            // ==========================================
            if (sei.hProcess != NULL) {
                // 1. Freeze the C++ engine and watch the game until it closes
                WaitForSingleObject(sei.hProcess, INFINITE);
                CloseHandle(sei.hProcess);

                // 2. The Game has closed! Time to heal the PC.
                if (doPower) {
                    // Force Windows back to the Balanced Power Plan to save heat/power
                    system("powercfg -setactive SCHEME_BALANCED");
                }
            }
        } else {
            std::cout << "ERROR: Could not launch game.\n";
        }
    }
    return 0;
}