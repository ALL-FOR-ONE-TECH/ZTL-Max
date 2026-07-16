//! OS auto-detection — identifies all 6 platform variants at runtime.
//! Compile-time cfg flags handle code paths; runtime fills version details.

use super::vector::EnvironmentFeatures;

/// OS type codes (must match training data encoding)
pub const OS_WINDOWS: u8 = 0;
pub const OS_LINUX: u8   = 1;
pub const OS_MACOS: u8   = 2;
pub const OS_WIN_ARM: u8 = 3;
pub const OS_LIN_ARM: u8 = 4;
pub const OS_MAC_ARM: u8 = 5;

/// CPU arch codes
pub const ARCH_X86_64:  u8 = 0;
pub const ARCH_AARCH64: u8 = 1;
pub const ARCH_X86_32:  u8 = 2;

/// Probe OS type, architecture, version, and privileges.
/// Fills the first 15 fields of EnvironmentFeatures.
pub fn probe(env: &mut EnvironmentFeatures) {
    probe_os_and_arch(env);
    probe_version(env);
    probe_privileges(env);
    probe_interpreters(env);
    log::debug!("[os_probe] os={} arch={} build={} admin={}",
        env.os_type, env.cpu_arch, env.os_build, env.admin_privileges);
}

// ─────────────────────────────────────────────────────────────────────────────

fn probe_os_and_arch(env: &mut EnvironmentFeatures) {
    // Compile-time OS selection — zero runtime overhead
    #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
    { env.os_type = OS_WINDOWS; env.cpu_arch = ARCH_X86_64; }

    #[cfg(all(target_os = "windows", target_arch = "aarch64"))]
    { env.os_type = OS_WIN_ARM; env.cpu_arch = ARCH_AARCH64; }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    { env.os_type = OS_LINUX; env.cpu_arch = ARCH_X86_64; }

    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    { env.os_type = OS_LIN_ARM; env.cpu_arch = ARCH_AARCH64; }

    #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
    { env.os_type = OS_MACOS; env.cpu_arch = ARCH_X86_64; }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    { env.os_type = OS_MAC_ARM; env.cpu_arch = ARCH_AARCH64; }

    // CPU core count — cross-platform
    env.cpu_cores = cpu_cores() as u8;
}

fn probe_version(env: &mut EnvironmentFeatures) {
    #[cfg(target_os = "windows")]
    { let (major, build) = windows_version(); env.os_major = major; env.os_build = build; }

    #[cfg(target_os = "linux")]
    { let (major, minor) = linux_kernel_version(); env.os_major = major; env.os_build = minor as u16; }

    #[cfg(target_os = "macos")]
    { let (major, _minor) = macos_version(); env.os_major = major; }
}

fn probe_privileges(env: &mut EnvironmentFeatures) {
    env.admin_privileges = is_elevated() as u8;
}

fn probe_interpreters(env: &mut EnvironmentFeatures) {
    env.powershell_version = detect_powershell_version();
    env.bash_available     = detect_bash() as u8;
    env.python_available   = detect_python() as u8;
}

// ── CPU cores ─────────────────────────────────────────────────────────────────

fn cpu_cores() -> usize {
    #[cfg(target_os = "windows")]
    {
        std::env::var("NUMBER_OF_PROCESSORS")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(4)
    }
    #[cfg(target_os = "linux")]
    {
        // Count lines in /sys/devices/system/cpu/present — no subprocess
        std::fs::read_to_string("/sys/devices/system/cpu/present")
            .ok()
            .and_then(|s| parse_cpu_range(&s))
            .unwrap_or(4)
    }
    #[cfg(target_os = "macos")]
    {
        use std::process::Command;
        Command::new("sysctl").arg("-n").arg("hw.logicalcpu")
            .output().ok()
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(4)
    }
}

#[cfg(target_os = "linux")]
fn parse_cpu_range(s: &str) -> Option<usize> {
    // Format: "0-7" or "0,1,2,3" or "0"
    let s = s.trim();
    if let Some(pos) = s.find('-') {
        let end: usize = s[pos+1..].parse().ok()?;
        Some(end + 1)
    } else {
        s.split(',').count().into()
    }
}

// ── Windows version ───────────────────────────────────────────────────────────

#[cfg(target_os = "windows")]
fn windows_version() -> (u8, u16) {
    use winapi::um::winreg::{RegOpenKeyExW, HKEY_LOCAL_MACHINE, RegCloseKey};
    use winapi::um::winnt::KEY_READ;
    use winapi::shared::minwindef::HKEY;
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;

    let subkey: Vec<u16> = OsStr::new(
        "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\0"
    ).encode_wide().collect();
    let current_build_val: Vec<u16> = OsStr::new("CurrentBuildNumber\0").encode_wide().collect();
    let major_val: Vec<u16> = OsStr::new("CurrentMajorVersionNumber\0").encode_wide().collect();

    let mut hkey: HKEY = std::ptr::null_mut();
    let status = unsafe {
        RegOpenKeyExW(HKEY_LOCAL_MACHINE, subkey.as_ptr(), 0, KEY_READ, &mut hkey)
    };
    if status != 0 || hkey.is_null() {
        return (10, 226); // safe default: Windows 10, build 22631
    }

    let major = read_dword(hkey, &major_val).unwrap_or(10) as u8;
    let build_str = read_sz_build(hkey, &current_build_val).unwrap_or(22631u32);
    let build = (build_str / 100) as u16; // 22631 → 226, fits in u16

    unsafe { RegCloseKey(hkey); }
    (major, build)
}

#[cfg(target_os = "windows")]
fn read_dword(hkey: winapi::shared::minwindef::HKEY, name: &[u16]) -> Option<u32> {
    use winapi::um::winreg::RegQueryValueExW;
    use winapi::um::winnt::REG_DWORD;
    use winapi::shared::minwindef::DWORD;
    let mut data: DWORD = 0;
    let mut data_len: DWORD = 4;
    let mut reg_type: DWORD = 0;
    let status = unsafe {
        RegQueryValueExW(hkey, name.as_ptr(), std::ptr::null_mut(),
            &mut reg_type, &mut data as *mut _ as *mut u8, &mut data_len)
    };
    if status == 0 && reg_type == REG_DWORD { Some(data) } else { None }
}

#[cfg(target_os = "windows")]
fn read_sz_build(hkey: winapi::shared::minwindef::HKEY, name: &[u16]) -> Option<u32> {
    use winapi::um::winreg::RegQueryValueExW;
    use winapi::shared::minwindef::DWORD;
    let mut buf = [0u16; 16];
    let mut buf_len: DWORD = (buf.len() * 2) as DWORD;
    let mut reg_type: DWORD = 0;
    let status = unsafe {
        RegQueryValueExW(hkey, name.as_ptr(), std::ptr::null_mut(),
            &mut reg_type, buf.as_mut_ptr() as *mut u8, &mut buf_len)
    };
    if status == 0 {
        let s = String::from_utf16_lossy(&buf);
        s.trim_end_matches('\0').parse().ok()
    } else { None }
}

#[cfg(not(target_os = "windows"))]
fn windows_version() -> (u8, u16) { (0, 0) }

// ── Linux kernel version ──────────────────────────────────────────────────────

#[cfg(target_os = "linux")]
fn linux_kernel_version() -> (u8, u8) {
    let uname = std::fs::read_to_string("/proc/version").unwrap_or_default();
    // Format: "Linux version 6.8.0-..."
    let mut parts = uname.split_whitespace().skip(2); // skip "Linux version"
    if let Some(ver) = parts.next() {
        let mut nums = ver.split('.');
        let major = nums.next().and_then(|s| s.parse().ok()).unwrap_or(5u8);
        let minor = nums.next().and_then(|s| s.parse().ok()).unwrap_or(4u8);
        return (major, minor);
    }
    (5, 4)
}

#[cfg(not(target_os = "linux"))]
fn linux_kernel_version() -> (u8, u8) { (0, 0) }

// ── macOS version ─────────────────────────────────────────────────────────────

#[cfg(target_os = "macos")]
fn macos_version() -> (u8, u8) {
    use std::process::Command;
    let out = Command::new("sw_vers").arg("-productVersion").output();
    if let Ok(o) = out {
        let s = String::from_utf8_lossy(&o.stdout);
        let mut parts = s.trim().split('.');
        let major = parts.next().and_then(|s| s.parse().ok()).unwrap_or(14u8);
        let minor = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0u8);
        return (major, minor);
    }
    (14, 0)
}

#[cfg(not(target_os = "macos"))]
fn macos_version() -> (u8, u8) { (0, 0) }

// ── Elevation check ───────────────────────────────────────────────────────────

fn is_elevated() -> bool {
    #[cfg(target_os = "windows")]
    {
        use winapi::um::processthreadsapi::{GetCurrentProcess, OpenProcessToken};
        use winapi::um::securitybaseapi::GetTokenInformation;
        use winapi::um::winnt::{TOKEN_QUERY, TOKEN_ELEVATION, TokenElevation};
        use winapi::shared::minwindef::DWORD;
        let mut token = std::ptr::null_mut();
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut ret_len: DWORD = 0;
        let ok = unsafe {
            GetTokenInformation(token, TokenElevation,
                &mut elevation as *mut _ as *mut _, 
                std::mem::size_of::<TOKEN_ELEVATION>() as DWORD,
                &mut ret_len)
        };
        unsafe { winapi::um::handleapi::CloseHandle(token); }
        ok != 0 && elevation.TokenIsElevated != 0
    }
    #[cfg(unix)]
    { unsafe { libc::geteuid() == 0 } }
}

// ── Interpreter detection ─────────────────────────────────────────────────────

fn detect_powershell_version() -> u8 {
    #[cfg(target_os = "windows")]
    {
        // Check registry: HKLM\SOFTWARE\Microsoft\PowerShell\3\PowerShellEngine
        // No subprocess spawning — direct registry read
        let path = "SOFTWARE\\Microsoft\\PowerShell\\3\\PowerShellEngine";
        if let Ok(key) = winreg::RegKey::predef(winreg::enums::HKEY_LOCAL_MACHINE)
            .open_subkey(path) {
            let ver: String = key.get_value("PowerShellVersion").unwrap_or_default();
            return ver.chars().next().and_then(|c| c.to_digit(10)).unwrap_or(0) as u8;
        }
        0
    }
    #[cfg(not(target_os = "windows"))]
    {
        // Check if pwsh is in PATH (PowerShell Core)
        std::process::Command::new("pwsh")
            .arg("--version")
            .output()
            .map(|o| if o.status.success() { 7 } else { 0 })
            .unwrap_or(0)
    }
}

fn detect_bash() -> bool {
    #[cfg(target_os = "windows")]
    { std::path::Path::new("C:\\Windows\\System32\\bash.exe").exists() }
    #[cfg(unix)]
    { std::path::Path::new("/bin/bash").exists() || std::path::Path::new("/usr/bin/bash").exists() }
}

fn detect_python() -> bool {
    #[cfg(target_os = "windows")]
    {
        std::path::Path::new("C:\\Python311\\python.exe").exists()
            || std::path::Path::new("C:\\Python312\\python.exe").exists()
            || which_in_path("python.exe")
    }
    #[cfg(unix)]
    {
        std::path::Path::new("/usr/bin/python3").exists()
            || std::path::Path::new("/usr/local/bin/python3").exists()
    }
}

#[cfg(target_os = "windows")]
fn which_in_path(name: &str) -> bool {
    std::env::var("PATH").unwrap_or_default()
        .split(';')
        .any(|p| std::path::Path::new(p).join(name).exists())
}
