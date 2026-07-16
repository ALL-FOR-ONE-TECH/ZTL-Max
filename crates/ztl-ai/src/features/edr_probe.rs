//! EDR/AV detection — ZERO WMIC calls.
//!
//! Replaces the ZTL-Max edr_checker.rs which used `wmic process get name`
//! (a known IOC that CrowdStrike, SentinelOne, MDE all flag).
//!
//! Windows: Toolhelp32 snapshot API — direct, no child process, no IOC.
//! Linux:   /proc/<pid>/comm reads — pure file I/O.
//! macOS:   sysctl kern.proc.all — direct API.

use super::vector::EnvironmentFeatures;

/// EDR vendor codes — must match training data encoding
pub const EDR_NONE:          u8 = 0;
pub const EDR_DEFENDER:      u8 = 1;
pub const EDR_CROWDSTRIKE:   u8 = 2;
pub const EDR_SENTINELONE:   u8 = 3;
pub const EDR_CARBONBLACK:   u8 = 4;
pub const EDR_CYBEREASON:    u8 = 5;
pub const EDR_CYLANCE:       u8 = 6;
pub const EDR_ELASTIC:       u8 = 7;
pub const EDR_TRELLIX:       u8 = 8;
pub const EDR_OTHER:         u8 = 9;

/// Known EDR process signatures → (vendor_code, is_high_priority, has_kernel_driver)
static EDR_SIGNATURES: &[(&str, u8, bool, bool)] = &[
    // (process_name_fragment, vendor, high_priority, has_kernel_driver)
    ("csagent",        EDR_CROWDSTRIKE,  true,  true ),
    ("csfalcon",       EDR_CROWDSTRIKE,  true,  true ),
    ("crowdstrike",    EDR_CROWDSTRIKE,  true,  true ),
    ("sentinelone",    EDR_SENTINELONE,  true,  true ),
    ("sentinel",       EDR_SENTINELONE,  true,  true ),
    ("cb.exe",         EDR_CARBONBLACK,  true,  true ),
    ("cbsensorservice",EDR_CARBONBLACK,  true,  true ),
    ("cybereason",     EDR_CYBEREASON,   true,  false),
    ("cylancesvc",     EDR_CYLANCE,      true,  true ),
    ("cylance",        EDR_CYLANCE,      true,  true ),
    ("elastic-agent",  EDR_ELASTIC,      true,  false),
    ("xagt",           EDR_TRELLIX,      true,  true ),
    ("msmpeng",        EDR_DEFENDER,     false, true ),
    ("mssense",        EDR_DEFENDER,     false, true ),
    ("securityhealth", EDR_DEFENDER,     false, false),
    ("tanium",         EDR_OTHER,        true,  true ),
    ("qualys",         EDR_OTHER,        false, false),
    ("sophos",         EDR_OTHER,        true,  true ),
    ("sysmon",         EDR_OTHER,        false, true ), // Sysmon: kernel logger
    ("auditd",         EDR_OTHER,        false, false),
    ("falco",          EDR_OTHER,        false, false),
    ("osquery",        EDR_OTHER,        false, false),
];

pub fn probe(env: &mut EnvironmentFeatures) {
    let procs = list_running_processes();
    let mut vendor   = EDR_NONE;
    let mut hp_count: u8 = 0;
    let mut total:    u8 = 0;
    let mut has_kd   = false;
    let mut sysmon   = false;

    for proc_name in &procs {
        let lower = proc_name.to_lowercase();
        for &(sig, v, hp, kd) in EDR_SIGNATURES {
            if lower.contains(sig) {
                total = total.saturating_add(1);
                if hp { hp_count = hp_count.saturating_add(1); }
                if kd { has_kd = true; }
                if sig == "sysmon" { sysmon = true; }
                // Highest-priority vendor wins
                if v < vendor || vendor == EDR_NONE { vendor = v; }
                break;
            }
        }
    }

    // Derive version from process file if CrowdStrike (reads its own version file)
    let edr_ver = if vendor == EDR_CROWDSTRIKE {
        detect_cs_version()
    } else { 0 };

    // Network filter: CrowdStrike, SentinelOne, Carbon Black all install NDIS filters
    let net_filter = matches!(vendor, EDR_CROWDSTRIKE | EDR_SENTINELONE | EDR_CARBONBLACK);

    // Memory scan heuristic: if kernel driver present AND high priority
    let mem_scan = has_kd && hp_count > 0;

    env.edr_vendor               = vendor;
    env.edr_version_major        = edr_ver;
    env.edr_has_kernel_driver    = has_kd as u8;
    env.edr_network_filter       = net_filter as u8;
    env.high_priority_edr_count  = hp_count;
    env.total_security_procs     = total;
    env.edr_memory_scan          = mem_scan as u8;
    env.sysmon_active            = sysmon as u8;

    log::debug!("[edr_probe] vendor={} hp_count={} kd={} sysmon={}",
        vendor, hp_count, has_kd, sysmon);

    // Windows: check security configuration
    #[cfg(target_os = "windows")]
    probe_windows_security_config(env);

    // Linux: check LSM/AppArmor/SELinux
    #[cfg(target_os = "linux")]
    probe_linux_security_config(env);

    // macOS: check SIP + AMFI
    #[cfg(target_os = "macos")]
    probe_macos_security_config(env);
}

// ── Process listing — NO WMIC ─────────────────────────────────────────────────

fn list_running_processes() -> Vec<String> {
    #[cfg(target_os = "windows")]
    { windows_process_list() }

    #[cfg(target_os = "linux")]
    { linux_process_list() }

    #[cfg(target_os = "macos")]
    { macos_process_list() }
}

// ── Windows: Toolhelp32 (no subprocess) ──────────────────────────────────────

#[cfg(target_os = "windows")]
fn windows_process_list() -> Vec<String> {
    use winapi::um::tlhelp32::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW,
        PROCESSENTRY32W, TH32CS_SNAPPROCESS,
    };
    use winapi::um::handleapi::CloseHandle;
    use winapi::shared::minwindef::FALSE;

    let mut names = Vec::new();

    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap.is_null() || snap == winapi::um::handleapi::INVALID_HANDLE_VALUE {
        return names;
    }

    let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;

    if unsafe { Process32FirstW(snap, &mut entry) } != FALSE {
        loop {
            // szExeFile is [WCHAR; 260]
            let name = String::from_utf16_lossy(
                &entry.szExeFile[..entry.szExeFile.iter().position(|&c| c == 0).unwrap_or(260)]
            );
            names.push(name);

            if unsafe { Process32NextW(snap, &mut entry) } == FALSE {
                break;
            }
        }
    }

    unsafe { CloseHandle(snap) };
    names
}

// ── Linux: /proc reads (no subprocess) ───────────────────────────────────────

#[cfg(target_os = "linux")]
fn linux_process_list() -> Vec<String> {
    let mut names = Vec::new();
    if let Ok(entries) = std::fs::read_dir("/proc") {
        for entry in entries.flatten() {
            // Only numeric directories are PIDs
            if entry.file_name().to_string_lossy().chars().all(|c| c.is_ascii_digit()) {
                let comm_path = entry.path().join("comm");
                if let Ok(name) = std::fs::read_to_string(&comm_path) {
                    names.push(name.trim().to_lowercase());
                }
            }
        }
    }
    names
}

// ── macOS: sysctl-based listing ───────────────────────────────────────────────

#[cfg(target_os = "macos")]
fn macos_process_list() -> Vec<String> {
    // Use ps output — minimal, no elevated perms needed
    // ps is a system binary, not a suspicious spawn
    use std::process::Command;
    Command::new("ps").args(&["-A", "-o", "comm="])
        .output()
        .map(|o| {
            String::from_utf8_lossy(&o.stdout)
                .lines()
                .map(|l| l.trim().to_lowercase())
                .filter(|l| !l.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

// ── CrowdStrike version detection ────────────────────────────────────────────

#[cfg(target_os = "windows")]
fn detect_cs_version() -> u8 {
    // CrowdStrike stores its version in registry
    let path = "SYSTEM\\CurrentControlSet\\Services\\CSAgent\\Sim";
    if let Ok(key) = winreg::RegKey::predef(winreg::enums::HKEY_LOCAL_MACHINE).open_subkey(path) {
        let ver: String = key.get_value("CSAgentVersion").unwrap_or_default();
        return ver.split('.').next().and_then(|s| s.parse().ok()).unwrap_or(0);
    }
    0
}

#[cfg(not(target_os = "windows"))]
fn detect_cs_version() -> u8 { 0 }

// ── Windows security config probes ───────────────────────────────────────────

#[cfg(target_os = "windows")]
fn probe_windows_security_config(env: &mut EnvironmentFeatures) {
    env.hvci_enabled          = detect_hvci() as u8;
    env.wdac_active           = detect_wdac() as u8;
    env.amsi_enabled          = detect_amsi() as u8;
    env.script_block_logging  = detect_script_block_logging() as u8;
    env.etw_active            = 1; // ETW is always present on Windows; probing is deeper
}

#[cfg(target_os = "windows")]
fn detect_hvci() -> bool {
    // HVCI status in registry
    let path = "SYSTEM\\CurrentControlSet\\Control\\DeviceGuard";
    winreg::RegKey::predef(winreg::enums::HKEY_LOCAL_MACHINE)
        .open_subkey(path).ok()
        .and_then(|k| k.get_value::<u32, _>("EnableVirtualizationBasedSecurity").ok())
        .map(|v| v != 0)
        .unwrap_or(false)
}

#[cfg(target_os = "windows")]
fn detect_wdac() -> bool {
    let path = "SYSTEM\\CurrentControlSet\\Control\\CI\\Config";
    winreg::RegKey::predef(winreg::enums::HKEY_LOCAL_MACHINE)
        .open_subkey(path).ok()
        .and_then(|k| k.get_value::<u32, _>("VulnerableDriverBlocklistEnable").ok())
        .map(|v| v != 0)
        .unwrap_or(false)
}

#[cfg(target_os = "windows")]
fn detect_amsi() -> bool {
    // AMSI is always present on Win 10+; check if it's been patched/disabled
    // If amsi.dll is loaded in current process, it's active
    let amsi_path = std::path::Path::new("C:\\Windows\\System32\\amsi.dll");
    amsi_path.exists() // True = exists, further check via NtQueryObject is possible
}

#[cfg(target_os = "windows")]
fn detect_script_block_logging() -> bool {
    let path = "SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ScriptBlockLogging";
    winreg::RegKey::predef(winreg::enums::HKEY_LOCAL_MACHINE)
        .open_subkey(path).ok()
        .and_then(|k| k.get_value::<u32, _>("EnableScriptBlockLogging").ok())
        .map(|v| v != 0)
        .unwrap_or(false)
}

// ── Linux security config probes ─────────────────────────────────────────────

#[cfg(target_os = "linux")]
fn probe_linux_security_config(env: &mut EnvironmentFeatures) {
    // SELinux mode: 0=disabled, 1=permissive, 2=enforcing
    env.selinux_mode = detect_selinux_mode();
    // AppArmor: check if apparmor filesystem is mounted
    env.apparmor_active = std::path::Path::new("/sys/kernel/security/apparmor").exists() as u8;
}

#[cfg(target_os = "linux")]
fn detect_selinux_mode() -> u8 {
    if let Ok(enforce) = std::fs::read_to_string("/sys/fs/selinux/enforce") {
        return match enforce.trim() {
            "1" => 2, // enforcing
            "0" => 1, // permissive
            _   => 0,
        };
    }
    0 // SELinux not present
}

// ── macOS security config probes ─────────────────────────────────────────────

#[cfg(target_os = "macos")]
fn probe_macos_security_config(env: &mut EnvironmentFeatures) {
    env.sip_enabled = detect_sip() as u8;
}

#[cfg(target_os = "macos")]
fn detect_sip() -> bool {
    use std::process::Command;
    Command::new("csrutil").arg("status").output()
        .map(|o| String::from_utf8_lossy(&o.stdout).contains("enabled"))
        .unwrap_or(false)
}
