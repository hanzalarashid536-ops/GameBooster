const { Command } = window.__TAURI__.shell;
const { open } = window.__TAURI__.dialog;

// Initialize UI from memory (remembering the last game and whitelist)
let selectedPath = localStorage.getItem("lastGamePath") || "";

if (selectedPath) {
    document.getElementById("path-text").innerText = selectedPath;
}
document.getElementById("custom-whitelist").value = localStorage.getItem("savedWhitelist") || "";

// ==========================================
// 1. Dynamic Task Counter
// ==========================================
function updateTaskCount() {
    const checkedBoxes = document.querySelectorAll('#process-list input[type="checkbox"]:checked');
    const countSpan = document.getElementById("task-count");
    if (countSpan) {
        countSpan.innerText = `(${checkedBoxes.length} apps selected)`;
    }
}

// ==========================================
// ==========================================
// 2. The Core Scanner & Smart Selector
// ==========================================
async function refreshProcesses() {
  const status = document.getElementById("status");
  status.innerText = "Scanning system...";
  
  try {
    const command = Command.sidecar("GameBoosterEngine", ["scan"]);
    const output = await command.execute();
    
    let processList = JSON.parse(output.stdout);
    
    // Read the whitelist and save it for next time
    const whitelistText = document.getElementById("custom-whitelist").value.toLowerCase();
    const whitelistArray = whitelistText.split(',').map(s => s.trim()).filter(s => s);
    localStorage.setItem("savedWhitelist", whitelistText);

    // ==========================================
    // NEW: YOUR CUSTOM HUNTER-KILLER VIP LIST
    // ==========================================
    const vipTargets = [
        "ollama", "idman", "onedrive", "msedge", "teams", 
        "steamwebhelper", "spotify", "whatsapp", "discord" 
    ];

    // Strict-Match Whitelist Filter (Hides safe apps completely)
    processList = processList.filter(proc => {
        const procName = proc.name.toLowerCase();
        for (const safeWord of whitelistArray) {
            if (procName === safeWord || procName === safeWord + ".exe") {
                return false; 
            }
        }
        return true; 
    });

    const container = document.getElementById("process-list");
    container.innerHTML = "";

    processList.forEach(proc => {
      const procNameLower = proc.name.toLowerCase();
      
      // SMART SELECTOR: Is this app on your VIP Hit-List?
      let isTarget = false;
      for (const target of vipTargets) {
          if (procNameLower.includes(target)) {
              isTarget = true;
              break;
          }
      }

      // If it's a target, check the box automatically. Otherwise, leave it unchecked.
      const checkedAttribute = isTarget ? "checked" : "";
      
      // Add a menacing red color to the text if it's a known bloatware target
      const textColor = isTarget ? "#ff5555" : "#eee";

      const div = document.createElement("div");
      div.className = "process-item";
      div.innerHTML = `
        <label style="color: ${textColor}; ${isTarget ? 'font-weight: bold;' : ''}">
          <input type="checkbox" value="${proc.pid}" ${checkedAttribute}> ${proc.name}
        </label>
        <span style="color: #aaa;">${(proc.ram / 1024 / 1024).toFixed(1)} MB</span>
      `;
      container.appendChild(div);
    });
    
    updateTaskCount(); 
    status.innerText = "System Status: Optimized";
  } catch (err) {
    status.innerText = "System Status: Scan Failed";
    console.error("Scan Error:", err);
  }
}

// Re-scan when the whitelist text changes
document.getElementById("custom-whitelist").addEventListener("input", refreshProcesses);

// Update counter if user manually clicks a checkbox
document.getElementById("process-list").addEventListener("change", updateTaskCount);

// ==========================================
// 3. UI Button Listeners
// ==========================================
document.getElementById("browse-btn").addEventListener("click", async () => {
  try {
    const newPath = await open({ filters: [{ name: 'Executables', extensions: ['exe'] }] });
    if (newPath) {
      selectedPath = newPath;
      document.getElementById("path-text").innerText = selectedPath;
      localStorage.setItem("lastGamePath", selectedPath); 
    }
  } catch (err) {
    console.error("Dialog Error:", err);
  }
});

document.getElementById("check-all").addEventListener("click", (e) => {
  e.preventDefault();
  const checkboxes = document.querySelectorAll('#process-list input[type="checkbox"]');
  checkboxes.forEach(cb => cb.checked = true);
  updateTaskCount(); 
});

// ==========================================
// 4. BEAST MODE EXECUTION
// ==========================================
document.getElementById("boost-btn").addEventListener("click", async () => {
  if (!selectedPath) {
    alert("Please select a game executable first!");
    return;
  }

  const pids = Array.from(document.querySelectorAll('#process-list input[type="checkbox"]:checked')).map(cb => cb.value);
  
  // Read the updated toggles
  const doNetwork = document.getElementById("toggle-network").checked ? "1" : "0";
  const doPower = document.getElementById("toggle-power").checked ? "1" : "0";
  const doGpuForce = document.getElementById("toggle-gpu").checked ? "1" : "0"; // Read GPU toggle
  
  const status = document.getElementById("status");
  status.innerText = "Applying Optimizations...";
  
  try {
    // 1. Change UI to show it is running
    status.innerText = "🎮 BOOST ACTIVE - WAITING FOR GAME TO CLOSE...";
    status.style.color = "#00ff00";
    
    // 2. Launch the engine (JavaScript will pause here until the game closes!)
    const command = Command.sidecar("GameBoosterEngine", ["boost", selectedPath, doNetwork, doPower, doGpuForce, ...pids]);
    await command.execute();
    
    // 3. This code only runs AFTER you exit the game
    status.innerText = "✅ GAME CLOSED - SYSTEM RESTORED";
    status.style.color = "#aaa";
    
    // Refresh the list to show any apps you manually reopened
    await refreshProcesses(); 
  } catch (err) {
    status.innerText = "Boost Error";
    console.error("Boost Error:", err);
  }
});

// ==========================================
// ==========================================
// 5. Live Vitals Heartbeat (RAM Tracker)
// ==========================================
async function updateVitals() {
    try {
        const command = Command.sidecar("GameBoosterEngine", ["monitor"]);
        const output = await command.execute();
        
        // THE SNITCH: If it fails, log the exact output so we can see it!
        if (output.code !== 0 || !output.stdout.includes("{")) {
            console.error("Engine Output Error:", output.stderr || output.stdout);
            return;
        }

        const vitals = JSON.parse(output.stdout);

        const ramBar = document.getElementById("ram-bar");
        const ramText = document.getElementById("ram-text");

        ramBar.style.width = vitals.ram_percent.toFixed(1) + "%";
        ramText.innerText = vitals.ram_percent.toFixed(1) + "%";

        // Dynamic Color System
        if (vitals.ram_percent > 85) {
            ramBar.style.background = "#ff3333"; 
            ramText.style.color = "#ff3333";
        } else if (vitals.ram_percent > 65) {
            ramBar.style.background = "#ffaa00"; 
            ramText.style.color = "#ffaa00";
        } else {
            ramBar.style.background = "#00ff00"; 
            ramText.style.color = "#00ff00";
        }
    } catch (err) {
        console.error("Vitals crashed:", err);
    }
}

// Initial Load & Loop Starters
refreshProcesses();
updateVitals();
setInterval(updateVitals, 2000); // Ping every 2 seconds
// ==========================================
// 6. The RAM Cache Flusher
// ==========================================
document.getElementById("flush-btn").addEventListener("click", async () => {
    const btn = document.getElementById("flush-btn");
    const originalText = btn.innerText;
    
    // UI Feedback: Make it look busy
    btn.innerText = "⏳ FLUSHING...";
    btn.disabled = true;
    btn.style.color = "#aaa";
    btn.style.borderColor = "#aaa";

    try {
        // Send the flush command to the C++ engine
        const command = Command.sidecar("GameBoosterEngine", ["flush"]);
        await command.execute();
        
        // Instantly ping the engine for new vitals so you can literally watch the bar drop!
        await updateVitals();
        
        // UI Feedback: Success
        btn.innerText = "✅ FLUSHED!";
        btn.style.color = "#00ff00";
        btn.style.borderColor = "#00ff00";
    } catch (err) {
        console.error("Flush failed", err);
        btn.innerText = "❌ ERROR";
        btn.style.color = "#ff3333";
        btn.style.borderColor = "#ff3333";
    }

    // Reset the button back to normal after 2 seconds
    setTimeout(() => {
        btn.innerText = originalText;
        btn.disabled = false;
        btn.style.color = "#00ff00";
        btn.style.borderColor = "#00ff00";
    }, 2000);
});