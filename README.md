<p align="center">
  <img src="logo.png" alt="ZTL Logo" width="200"/>
</p>

<h1 align="center">ZTL - Zero Trust Link</h1>

<p align="center">
  <strong>Next-Generation Adversary Simulation & Covert Operations Framework</strong>
</p>

<p align="center">
  <a href="https://www.rust-lang.org/"><img src="https://img.shields.io/badge/rust-1.70%2B-orange?style=flat-square&logo=rust" alt="Rust Version"/></a>
  <img src="https://img.shields.io/badge/platform-Windows%20%7C%20Linux%20%7C%20macOS-blue?style=flat-square" alt="Platform"/>
  <img src="https://img.shields.io/badge/architecture-x86__64-purple?style=flat-square" alt="Arch"/>
  <img src="https://img.shields.io/badge/license-Private-red?style=flat-square" alt="License"/>
  <img src="https://img.shields.io/badge/version-1.3.0-green?style=flat-square" alt="Version"/>
</p>

> [!WARNING]  
> **DISCLAIMER:** ZTL is developed strictly for authorized Red Teaming, adversary simulation, and security research. The authors hold no responsibility for the misuse of this tool.

---

## ⚡ Overview

ZTL (Zero Trust Link) is an elite, Rust-based remote administration framework built from the ground up to bypass modern Endpoint Detection and Response (EDR) solutions. By combining the memory safety of Rust with low-level native C and Assembly modules, ZTL achieves unprecedented stealth.

Instead of traditional web dashboards, ZTL operates entirely via **Telegram Bot API**, offering operators ubiquitous, encrypted, and instantaneous C2 control from anywhere in the world.

---

## 🏗️ Architecture Flow

ZTL is built on a highly modular "Hydra" architecture. The agent integrates native C/ASM stealth mechanisms directly into the Rust runtime to maintain absolute memory hygiene.

```mermaid
graph TD
    classDef operator fill:#2b2b2b,stroke:#00ff00,stroke-width:2px,color:#fff;
    classDef agent fill:#1e1e1e,stroke:#00aaff,stroke-width:2px,color:#fff;
    classDef stealth fill:#3a0000,stroke:#ff3333,stroke-width:1px,color:#fff;
    classDef payload fill:#003300,stroke:#33ff33,stroke-width:1px,color:#fff;

    O[📱 Operator Telegram] -->|Commands| T[🤖 Telegram API API]
    T -->|AES-256-GCM / JSON| C2[🖥️ ZTL C2 Server]
    
    C2 <-->|Malleable Profile <br/> HTTPS / DNS / TCP| CE(Comms Engine)
    
    subgraph Target Machine [Target Machine Environment]
        subgraph Hydra Agent [ZTL Agent Process]
            CE <--> TM{Task Manager}
            
            TM --> |Tasking| NE(Native Execution)
            TM --> |Tasking| DNE(.NET Engine)
            
            subgraph Native Stealth Core
                NE --> G[Module 1: GhostStack <br/> Call Stack Spoofing]:::stealth
                NE --> H[Module 2: HWBP <br/> Patchless AMSI/ETW]:::stealth
                NE --> F[Module 4: Foliage <br/> APC Sleep Encryption]:::stealth
                NE --> P[Module 5: PEB Resolver <br/> Import-Free API]:::stealth
            end
            
            subgraph Payload Execution
                DNE -.-> |In-Memory| R(Rubeus.exe):::payload
                DNE -.-> |In-Memory| S(Seatbelt.exe):::payload
            end
        end
    end
    
    class O,T,C2 operator;
    class CE,TM,NE,DNE agent;
```

---

## 🥷 Native Stealth Modules (v1.3.0)

ZTL employs state-of-the-art tradecraft to evade Ring 3 (Userland) EDR hooks and memory scanners.

| Module | Technique | Evasion Purpose |
|--------|-----------|-----------------|
| **GhostStack** | RDTSC XOR-encrypted heap backup | Evades ETW thread telemetry and memory scanners by spoofing the call stack to look like legitimate thread pool threads. |
| **HWBP Bypass** | Hardware Breakpoint Hooking | Achieves "patchless" AMSI and ETW bypass using CPU debug registers (DR0-DR3), avoiding memory modification heuristics. |
| **Foliage Sleep** | APC-based Memory Encryption | Evades memory scanning during sleep by queueing APCs to encrypt the `.text` section with RC4, preventing EDR timer-queue correlation. |
| **PEB Resolver** | Import-Free API Resolution | Resolves all native function addresses dynamically by walking the PEB and matching CRC32 hashes. Zero static API imports. |
| **.NET Engine** | In-Process CLR Hosting | Executes C# tools (Seatbelt, Rubeus) entirely in memory via COM interfaces, completely avoiding noisy `fork & run` patterns. |

---

## 🚀 Core Features

* **Malleable C2 Profiles**: Disguise traffic as legitimate Microsoft Update telemetry or generic JSON.
* **PPID Spoofing**: Spawn child processes under legitimate parent processes (e.g., `explorer.exe`).
* **Direct Syscalls**: Bypass userland API hooks using native assembly stubs.
* **AES-256-GCM**: Every agent session negotiates a unique, ephemeral cryptographic key.
* **Web File Server**: Built-in, browser-accessible Windows Explorer-style drive browser for exfiltration.
* **Anti-VM/Analysis**: WMI-free hardware checks to detect sandboxes and analysts.

---

## 🎮 Telegram Command Reference

Control your fleet directly from Telegram:

**Execution & Movement:**
* `/shell <cmd>` — Execute shell command (hidden window)
* `/dotnet <agent> <path>` — Execute compiled .NET assembly in-memory
* `/spawnstealth <cmd>` — Execute with PPID spoofing

**System & Espionage:**
* `/screenshot` — Capture screen
* `/ps` — List running processes
* `/clipboard` — Steal clipboard content
* `/stealth` — Audit active evasion modules

**File Operations:**
* `/download <path>` — Exfiltrate file
* `/upload <path>` — Drop file to target
* `/ls <path>` — Directory listing

---

## ⚙️ Installation & Build

### Prerequisites
* Rust 1.70+
* `x86_64-w64-mingw32-gcc` (for cross-compiling native modules)

### Building the Agent

```bash
# Clone the repository
git clone https://github.com/whoamikiddie/rust-zlt.git
cd rust-zlt

# Cross-compile for Windows from Linux/macOS
rustup target add x86_64-pc-windows-gnu
cargo build --release --target x86_64-pc-windows-gnu
```

The resulting binary (`ztl.exe`) will have a uniquely randomized structure per build to defeat static hashing.

---

## 📚 Inspirations & References

ZTL's tradecraft is heavily inspired by industry-leading offensive security frameworks and research. If you are interested in the low-level techniques used here, check out these excellent repositories:

* **[Havoc C2](https://github.com/HavocFramework/Havoc)** - Modern, extensible C2 framework by C5pider.
* **[Sliver](https://github.com/BishopFox/sliver)** - Powerful cross-platform Go C2 by BishopFox.
* **[GhostPack](https://github.com/GhostPack)** - The gold standard for offensive .NET tradecraft (Seatbelt, Rubeus).
* **[Ekko](https://github.com/Cracked5pider/Ekko)** - Groundbreaking sleep obfuscation technique.
* **[AV-EDR-Killer](https://github.com/xM0kht4r/AV-EDR-Killer)** - Advanced BYOVD EDR terminating techniques.

---

## 📜 Version History

| Version | Date | Changes |
|---------|------|---------|
| **1.3.0** | 2026-04 | Native Engine rewrite, GhostStack, HWBP Bypass, PEB Resolver, Foliage Sleep, .NET execution. |
| **1.2.0** | 2025-12 | ETW Patching, Indirect Syscalls, Basic Sleep Obfuscation. |
| **1.1.0** | 2025-11 | Persistence mechanisms, File server improvements. |
| **1.0.0** | 2025-10 | Initial release. |

<p align="center">
  <em>Developed for the modern operator.</em>
</p>
