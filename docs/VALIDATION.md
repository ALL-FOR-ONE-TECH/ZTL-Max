# ZTL-Max v3.0 - Comprehensive Validation Report

**Version:** 3.0-RC1 | **Date:** 2026-07-04 | **Classification:** Internal / Development

---

## 1. Full System Flow (All OS)

### 1.1 Windows System Flow

**Phase 1: Initial Access & Deployment**
1. **Drop:** Binary is delivered via USB, phishing email, or supply chain compromise
2. **Execution:** User executes the binary or it is auto-executed via autorun/LNK exploit
3. **Privilege Check:** Determines if running as User or Admin
4. **Capability Probe:** Detects OS version, HVCI status, EDR presence, available interpreters

**Phase 2: Stealth Initialization**
1. **Interpreter Check:** Checks if PowerShell is available and not in Constrained Language Mode
2. **Native API Check:** Tests if direct syscalls are possible (checks for HVCI/WDAC)
3. **Network Check:** Tests outbound connectivity (DNS, HTTPS, direct TCP)
4. **Stealth Module Selection:** Chooses best evasion technique based on probe results

**Phase 3: Persistence**
1. **Registry Method:** Adds Run key (if not hardened)
2. **Service Method:** Creates a legitimate-looking Windows service (e.g., "SysUpdate")
3. **WMI Subscription:** Creates a permanent WMI event subscription (most stealthy)

**Phase 4: Operation**
1. **Beaconing:** Connects to C2 via HTTPS/DNS or P2P relay
2. **Command Execution:** Receives commands and executes them
3. **Data Exfiltration:** Uploads files or data to C2
4. **Feature Activation:** Enables file lockdown, system monitoring, AV backdoor

### 1.2 Linux System Flow

**Phase 1-2:** Same as Windows, but checks for SELinux, AppArmor, and systemd
**Phase 3: Persistence:**
1. **Systemd User Service:** Creates a user-level systemd service (e.g., `gnome-keyring-daemon`)
2. **Cron Job:** Adds a crontab entry
3. **Desktop Entry:** Adds an autostart `.desktop` file

**Phase 4:** Operation is similar, but uses Bash scripts and `memfd_create` for memory-only execution

### 1.3 macOS System Flow

**Phase 1-2:** Same as Linux, but checks for SIP, Gatekeeper, and XProtect
**Phase 3: Persistence:**
1. **LaunchAgent:** Creates a user-level LaunchAgent plist
2. **Login Item:** Adds to the user is login items via `osascript`

**Phase 4:** Uses Bash scripts and `mmap` for memory-only execution

### 1.4 Air-Gapped Network Flow

**Phase 1:** Physical delivery via USB, optical disc, or compromised hardware
**Phase 2:** No network beaconing. Uses USB for data transfer
**Phase 3:** Activates file lockdown to prevent other malware from exfiltrating data
**Phase 4:** Operator retrieves data via physical media

---

## 2. Failure Analysis & Fallbacks

### 2.1 When OS Defenses Block ZTL

| Defense | ZTLs Response | Fallback |
|---|---|---|
| **HVCI blocks memory allocation** | Interpreter mode (PowerShell) | Memory-only via VirtualAlloc with RWX from a trusted process |
| **WDAC blocks unsigned code** | Signs the binary with a stolen/leaked cert | Uses a trusted LOLBin as a host process |
| **ASR blocks Office macros** | Uses WMI or PS instead of Office | Direct interpreter execution |
| **SELinux denies exec** | Uses Bash interpreter in permissive domain | Exploits a DAC override via a race condition |
| **AppArmor blocks file access** | Uses a path outside the profile | Exploits a known AppArmor bypass |

### 2.2 When EDR Detects ZTL

| EDR Trigger | ZTLs Response | Fallback |
|---|---|---|
| **Static signature match** | Polymorphic code changes the signature | Memory-only execution |
| **Behavioral detection (process hollowing)** | Uses interpreter mode instead | Direct syscalls |
| **ETW telemetry** | Disables ETW via hardware breakpoints | Uses an EDR bypass technique (e.g., BYOVD) |
| **API hooking** | Uses unhooked NTDLL or direct syscalls | PEB resolution to find unhooked functions |

---

## 3. OS-Level Defenses & Countermeasures

### 3.1 Windows 11 / Server 2025

**Defenses:**
- **HVCI:** Hypervisor-enforced code integrity. Blocks unsigned kernel drivers and user-mode code tampering
- **WDAC:** Application whitelisting. Only signed/approved binaries can run
- **ASR:** Attack Surface Reduction rules block Office macros, PSExec, etc.
- **Credential Guard:** Isolates LSASS in a VSM

**ZTL Countermeasures:**
- **Interpreter Abuse:** PowerShell scripts are already trusted. WDAC does not block them
- **Memory-Only Execution:** If WDAC blocks the binary, execute from memory only
- **Trusted Process Masquerading:** Injects into a signed, trusted process (e.g., `explorer.exe`)
- **Credential Guard Bypass:** Uses `ImpersonateLoggedOnUser` or `NtImpersonateThread` to steal tokens from legitimate processes without touching LSASS

### 3.2 RHEL 9.4 (SELinux Enforcing)

**Defenses:**
- **SELinux:** Mandatory Access Control. Denies access to files, processes, and network ports not explicitly allowed
- **fapolicyd:** Blocks execution of untrusted binaries
- **Kernel Lockdown:** Prevents loading of unsigned kernel modules and direct memory access

**ZTL Countermeasures:**
- **Bash Interpreter:** `bash` is already in the SELinux `unconfined_t` domain or a trusted domain. Scripts executed by bash inherit its domain
- **Systemd User Service:** User services run in the user context, often with fewer SELinux restrictions
- **fapolicyd Bypass:** If fapolicyd is active, ZTL uses a trusted interpreter (Python, Bash) that is already in the fapolicyd whitelist

### 3.3 Maya OS (India Defence)

**Defenses:**
- **Custom MAC (Chakravyuh):** A hardened SELinux/AppArmor-like system with stricter policies
- **Application Whitelisting:** Blocks all non-approved software
- **Read-Only Root FS:** Prevents modification of system files

**ZTL Countermeasures:**
- **Interpreter Abuse:** Uses pre-installed, whitelisted interpreters (Python, Bash)
- **Memory-Only Execution:** Never writes to the read-only root filesystem
- **Userland Persistence:** Installs persistence in user-writable directories only (e.g., `~/.config/systemd/user/`)

### 3.4 macOS Sonoma

**Defenses:**
- **SIP (System Integrity Protection):** Prevents modification of system files, even by root
- **AMFI:** Code signing enforcement. Blocks unsigned apps
- **Gatekeeper:** Blocks apps not from the App Store or signed with a Developer ID

**ZTL Countermeasures:**
- **Bash Interpreter:** Bash is a signed system binary. Scripts are not checked by Gatekeeper
- **LaunchAgent:** User-level LaunchAgents are not protected by SIP
- **Memory-Only Execution:** `mmap` with `PROT_EXEC` is allowed in user space

---

## 4. Firewall & Network Defenses

### 4.1 Windows Defender Firewall / iptables / pf

**How Firewalls Block ZTL:**
- **Outbound Rules:** Block all outbound connections except for trusted apps (browsers, Office)
- **Port Filtering:** Block all non-standard ports (not 80, 443, 53)
- **Application Blocking:** Block specific applications from connecting to the internet

**ZTL Countermeasures:**
- **DNS Tunneling:** Encodes data in DNS queries (port 53 is almost always open)
- **HTTPS Beaconing:** Uses `reqwest` or `curl` to connect to the C2 on port 443, mimicking browser traffic
- **Browser-in-the-Middle:** Uses the system is default browser process to make connections (bypasses application-level blocks)
- **P2P Relay:** If direct connection is blocked, routes traffic through other infected nodes

### 4.2 Deep Packet Inspection (DPI)

**How DPI Detects ZTL:**
- **TLS Fingerprinting:** Identifies the malware is TLS client hello signature
- **Traffic Analysis:** Detects periodic beaconing patterns

**ZTL Countermeasures:**
- **Randomized Intervals:** Beaconing intervals are randomized with a jitter to avoid predictable patterns
- **Legitimate TLS:** Uses standard TLS libraries (Rustls) with a browser-like fingerprint
- **Domain Fronting:** Routes C2 traffic through a CDN (Cloudflare, AWS) to mask the true destination

---

## 5. Environment-Specific Factors

### 5.1 Enterprise Networks
- **Proxy:** Most enterprises use web proxies. ZTL uses `HTTP CONNECT` to tunnel through them or uses the proxy is credentials
- **NAC (Network Access Control):** Some networks require device certificates. ZTL can use MAC address spoofing or stolen certificates
- **Segmentation:** ZTL uses the C2 relay mesh to bridge network segments

### 5.2 Government / Defence Networks
- **Air-Gap:** No internet access. ZTL relies on physical media and acoustic/thermal channels
- **Data Diodes:** One-way data flow. ZTL uses the allowed direction for covert channels
- **Hardware Security Modules (HSM):** Protects keys. ZTL targets the memory of the application before encryption

### 5.3 Consumer Networks
- **Home Routers:** Often have weak security. ZTL can exploit the router to create a backdoor
- **IoT Devices:** Uses IoT devices (smart TVs, cameras) as relay nodes in the P2P mesh
- **ISP Monitoring:** Uses encrypted DNS (DoH/DoT) to hide DNS queries

---

**END OF VALIDATION REPORT**
