<p align="center">
  <img src="logo.png" alt="ZTL Logo" width="200"/>
</p>

<h1 align="center">ZTL - Zero Trace Link</h1>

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

- **PPID Spoofing** - Spawn processes under legitimate parents (explorer.exe, svchost.exe)
- **ETW Patching** - Disable Event Tracing for Windows
- **Indirect Syscalls** - Bypass userland API hooks
- **Sleep Obfuscation** - Encrypted memory during sleep periods
- **AMSI Bypass** - Evade Antimalware Scan Interface
- **Anti-VM Detection** - Detect and evade virtual machine analysis
- **EDR Detection** - Identify running security products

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

## Stealth Modules

### PPID Spoofing

Spawns child processes under legitimate parent processes to evade behavioral detection.

```
Supported Parents:
- explorer.exe (Windows Explorer)
- svchost.exe (Service Host)
- RuntimeBroker.exe
- sihost.exe
- taskhostw.exe
```

### ETW Patching

Disables Event Tracing for Windows to prevent telemetry collection by security products.

### Indirect Syscalls

Executes system calls directly, bypassing userland hooks placed by EDR solutions.

### Sleep Obfuscation

Encrypts memory regions during sleep periods to evade memory scanning.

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
| 1.3.0 | 2026-01 | PPID Spoofing, Windows Drive Browser, Enhanced Telegram |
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
