<p align="center">
  <img src="logo.png" alt="ZTL Logo" width="200"/>
</p>

<h1 align="center">ZTL - Zero Trust Link</h1>

<p align="center">
  <strong>Advanced Remote Administration Tool Built in Rust</strong>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/rust-1.70%2B-orange?style=flat-square&logo=rust" alt="Rust Version"/>
  <img src="https://img.shields.io/badge/platform-Windows%20%7C%20Linux%20%7C%20macOS-blue?style=flat-square" alt="Platform"/>
  <img src="https://img.shields.io/badge/license-Private-red?style=flat-square" alt="License"/>
  <img src="https://img.shields.io/badge/version-1.3.0-green?style=flat-square" alt="Version"/>
</p>

---

## Table of Contents

- [Overview](#overview)
- [Features](#features)
- [Architecture](#architecture)
- [Installation](#installation)
- [Configuration](#configuration)
- [Usage](#usage)
- [Telegram Commands](#telegram-commands)
- [Stealth Modules](#stealth-modules)
- [File Server](#file-server)
- [Building from Source](#building-from-source)
- [Security Considerations](#security-considerations)

---

## Overview

ZTL (Zero Trust Link) is a sophisticated remote administration framework written in Rust, designed for authorized security assessments and system administration. It provides secure remote access capabilities with advanced evasion techniques for security research purposes.

### Key Highlights

| Feature | Description |
|---------|-------------|
| Cross-Platform | Supports Windows, Linux, and macOS |
| Stealth Operations | Advanced EDR/AV evasion capabilities |
| Telegram Integration | Full remote control via Telegram bot |
| Web File Server | Browser-based file management |
| Persistence | Multiple persistence mechanisms |
| Encryption | AES-256 encrypted communications |

---

## Features

### Core Capabilities

- **Remote Shell Access** - Execute commands remotely with output streaming
- **File Operations** - Upload, download, browse, and manage files
- **System Information** - CPU, memory, disk, network, and process monitoring
- **Screenshot Capture** - Remote screen capture capability
- **Clipboard Access** - Read and write clipboard content
- **Process Management** - List, kill, and spawn processes

### Stealth Features

- **GhostStack (Call Stack Spoofing)** - RDTSC XOR-encrypted heap backup for thread stack frames
- **HWBP Bypass** - Patchless AMSI/ETW evasion using hardware breakpoints (DR0-DR3)
- **PEB API Resolver** - Import-free API resolution via PEB walk and CRC32 hashing
- **Foliage Sleep** - APC-based `.text` encryption during sleep cycles
- **In-Memory .NET Execution** - Host CLR directly to run assemblies without `fork&run`
- **PPID Spoofing** - Spawn processes under legitimate parents (explorer.exe, svchost.exe)
- **Anti-VM & Anti-Analysis** - WMI-free hardware checks and artifact detection

### Network Features

- **Ngrok Integration** - Automatic tunnel creation for NAT traversal
- **Resilient Transfers** - Chunked file transfers with resume capability
- **Connectivity Monitoring** - Automatic reconnection on network loss
- **Port Management** - Dynamic port allocation and management

---

## Architecture

```
src/
├── core/                   # Configuration and core utilities
├── emergency/              # Emergency shutdown and cleanup
├── file_operations/        # File server and file handling
├── integrations/           # Telegram bot and notifications
├── network/                # Networking, tunnels, and transfers
├── persistence/            # Auto-start and persistence mechanisms
├── security/               # Encryption, authentication, obfuscation
├── stealth/                # EDR evasion and stealth modules
├── testing/                # Testing utilities
└── utils/                  # Helper functions
```

---

## Installation

### Prerequisites

- Rust 1.70 or higher
- Cargo package manager
- OpenSSL development libraries (Linux)

### Quick Install (Linux/macOS)

```bash
chmod +x setup-ztl.sh
./setup-ztl.sh
```

### Manual Installation

```bash
# Clone the repository
git clone https://github.com/whoamikiddie/rust-zlt.git
cd rust-zlt

# Build release binary
cargo build --release

# Binary location
./target/release/ztl
```

---

## Configuration

Configuration is managed through the `src/core/config.rs` file. Key settings include:

| Setting | Description |
|---------|-------------|
| `c1` | Primary Telegram Chat ID |
| `c2` | Secondary Telegram Chat ID |
| `bot_token` | Telegram Bot API Token |
| `ngrok_token` | Ngrok Authentication Token |
| `encryption_key` | AES-256 Encryption Key |

---

## Usage

### Starting the Agent

```bash
# Standard execution
./ztl

# With verbose logging
RUST_LOG=debug ./ztl
```

### Service Installation

**Linux (systemd)**
```bash
sudo cp installer-script/zlt.service /etc/systemd/system/
sudo systemctl enable ztl
sudo systemctl start ztl
```

**macOS (launchd)**
```bash
cp installer-script/com.zlt.service.plist ~/Library/LaunchAgents/
launchctl load ~/Library/LaunchAgents/com.zlt.service.plist
```

---

## Telegram Commands

### System Commands

| Command | Description |
|---------|-------------|
| `/start` | Initialize connection and show menu |
| `/info` | Display system information |
| `/ps` | List running processes |
| `/users` | Show logged-in users |
| `/uptime` | Display system uptime |
| `/cpu` | Show CPU usage |
| `/memory` | Display memory statistics |

### Execution Commands

| Command | Description |
|---------|-------------|
| `/shell <cmd>` | Execute shell command |
| `/spawnstealth <cmd>` | Execute with PPID spoofing |
| `/kill <pid>` | Terminate process by PID |

### File Commands

| Command | Description |
|---------|-------------|
| `/download <path>` | Download file from target |
| `/upload` | Upload file to target |
| `/ls <path>` | List directory contents |
| `/cd <path>` | Change working directory |
| `/pwd` | Print working directory |

### Stealth Commands

| Command | Description |
|---------|-------------|
| `/stealth` | Show stealth module status |
| `/screenshot` | Capture screen |
| `/clipboard` | Read clipboard content |
| `/dns` | Display DNS cache |

### Control Commands

| Command | Description |
|---------|-------------|
| `/persist` | Enable persistence |
| `/unpersist` | Disable persistence |
| `/shutdown` | Graceful shutdown |
| `/killswitch` | Emergency termination |

---

## Native Stealth Modules

### Module 1: GhostStack (Call Stack Spoofing)
Evades ETW thread telemetry and memory scanners by spoofing the call stack to look like legitimate thread pool threads. The real return addresses are backed up to the heap and XOR-encrypted using a key derived from the CPU's Time Stamp Counter (`__rdtsc()`).

### Module 2: HWBP Bypass (Hardware Breakpoints)
Achieves "patchless" AMSI and ETW bypass. Instead of modifying memory (which triggers EDR memory protection heuristics), it uses CPU debug registers (DR0-DR3) and a Vectored Exception Handler (VEH) to manipulate registers exactly when AMSI/ETW functions are called.

### Module 4: Foliage Sleep
Evades memory scanning during sleep by queueing APCs (Asynchronous Procedure Calls) to transition memory permissions, encrypt the `.text` section using `SystemFunction032` (RC4), and sleep. Using APCs prevents EDRs from correlating timer queues with memory protection changes.

### Module 5: PEB Resolver
Ensures the agent has zero static imports for suspicious APIs. All native function addresses are resolved dynamically at runtime by walking the Process Environment Block (PEB) and matching CRC32 hashes of exported function names.

### In-Memory .NET Execution
Unlike traditional C2s that use `fork&run` (spawning `rundll32` and injecting), ZTL hosts the .NET Common Language Runtime (CLR) directly inside the agent process via COM interfaces. This allows execution of C# offensive tools (Seatbelt, Rubeus) filelessly without noisy process creation.

---

## File Server

ZTL includes a built-in web file server accessible via browser.

### Features

- Windows Explorer-style drive browser
- Directory navigation with breadcrumbs
- File upload and download
- Folder ZIP download
- File preview (images, text, HTML)
- Secure session-based authentication

### Access

1. Start ZTL agent
2. Access via ngrok URL or local address on the configured port
3. Login with configured credentials
4. Browse and manage files

---

## Building from Source

### Development Build

```bash
cargo build
```

### Release Build (Optimized)

```bash
cargo build --release
```

### Cross-Compilation

**Windows (from Linux/macOS)**
```bash
rustup target add x86_64-pc-windows-gnu
cargo build --release --target x86_64-pc-windows-gnu
```

**Linux (from macOS)**
```bash
rustup target add x86_64-unknown-linux-gnu
cargo build --release --target x86_64-unknown-linux-gnu
```

---

## Security Considerations

> **WARNING**: This tool is intended for authorized security assessments and legitimate system administration only. Unauthorized access to computer systems is illegal.

### Legal Notice

- Obtain proper authorization before deployment
- Follow all applicable laws and regulations
- Use only in controlled environments or with explicit permission
- The authors are not responsible for misuse of this software

### Operational Security

- Change default encryption keys before deployment
- Use unique Telegram bot tokens for each deployment
- Rotate credentials regularly
- Monitor for unauthorized access

---

## Version History

| Version | Date | Changes |
|---------|------|---------|
| 1.3.0 | 2026-04 | Native Engine rewrite, GhostStack, HWBP Bypass, PEB Resolver, Foliage, .NET execution |
| 1.2.0 | 2025-12 | ETW Patching, Indirect Syscalls, Sleep Obfuscation |
| 1.1.0 | 2025-11 | Persistence mechanisms, File server improvements |
| 1.0.0 | 2025-10 | Initial release |

---

## License

This project is proprietary software. All rights reserved.

---

<p align="center">
  <strong>Built with Rust for performance, safety, and stealth.</strong>
</p>
