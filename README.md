# 🚀 Windows Beast Mode - Game Booster

A lightweight, hardware-accelerated system optimizer built with **Tauri, JavaScript, and C++**.

## 🧠 Features
* **Smart Hunter-Killer:** Automatically detects and terminates known background resource hogs (like Edge, Spotify, and Ollama) before gaming.
* **Iris Xe RAM Trimmer:** Uses Windows APIs to flush the standby RAM cache, freeing up Gigabytes of memory specifically for integrated graphics.
* **Maximum GPU Priority:** Injects registry keys to force the Windows kernel to assign absolute maximum graphics priority to the game.
* **Auto-Restore (Un-Booster):** Silently monitors the game process and automatically restores the PC to the "Balanced" power plan the moment the game closes.

## 🛠️ Tech Stack
* **Frontend:** HTML, CSS, JavaScript
* **Backend:** Rust (Tauri Framework)
* **Core Engine:** C++17 (Windows API)

## ⚙️ How to Run locally
1. Clone the repository.
2. Run `npm install` to install dependencies.
3. Run `npm run tauri dev` to launch the development environment.
4. Run `npm run tauri build` to compile the standalone `.exe`.