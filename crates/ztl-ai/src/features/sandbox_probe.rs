//! 20-signal sandbox detection engine.
//!
//! Replaces the hardcoded-weight scoring in ZTL-Max sandbox_check.rs.
//! Raw signals are collected here and passed to the GBDT model as
//! individual features — the AI learns the real weights, not us.

use super::vector::EnvironmentFeatures;

pub fn probe(env: &mut EnvironmentFeatures) {
    env.ram_gb                    = get_ram_gb();
    env.uptime_minutes            = get_uptime_minutes();
    env.debugger_present          = detect_debugger() as u8;
    env.emulation_detected        = detect_emulation() as u8;
    env.screen_width              = get_screen_width();
    env.desktop_file_count        = count_desktop_files().min(255) as u8;
    env.recent_file_count         = count_recent_files().min(255) as u8;
    env.sandbox_username          = is_sandbox_username() as u8;
    env.disk_size_gb              = get_disk_size_gb();
    env.process_count             = count_processes().min(255) as u8;
    env.mouse_active              = detect_mouse_activity() as u8;
    env.virtual_gpu               = detect_virtual_gpu() as u8;
    env.hypervisor_bit            = detect_hypervisor_cpuid() as u8;
    env.browser_history_count     = count_browser_history().min(255) as u8;
    env.font_count                = count_installed_fonts().min(255) as u8;
    env.sandbox_registry_artifacts = detect_sandbox_registry() as u8;

    log::debug!(
        "[sandbox_probe] ram={}GB uptime={}min dbg={} emu={} screen={} proc={} hv={}",
        env.ram_gb, env.uptime_minutes, env.debugger_present,
        env.emulation_detected, env.screen_width, env.process_count, env.hypervisor_bit
    );
}

// ── RAM ───────────────────────────────────────────────────────────────────────

fn get_ram_gb() -> u8 {
    #[cfg(target_os = "windows")]
    {
        use winapi::um::sysinfoapi::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
        let mut ms: MEMORYSTATUSEX = unsafe { std::mem::zeroed() };
        ms.dwLength = std::mem::size_of::<MEMORYSTATUSEX>() as u32;
        if unsafe { GlobalMemoryStatusEx(&mut ms) } != 0 {
            return (ms.ullTotalPhys / (1024 * 1024 * 1024)) as u8;
        }
        8
    }
    #[cfg(target_os = "linux")]
    {
        // /proc/meminfo — no subprocess
        let content = std::fs::read_to_string("/proc/meminfo").unwrap_or_default();
        for line in content.lines() {
            if line.starts_with("MemTotal:") {
                let kb: u64 = line.split_whitespace()
                    .nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
                return (kb / (1024 * 1024)) as u8;
            }
        }
        8
    }
    #[cfg(target_os = "macos")]
    {
        use std::process::Command;
        Command::new("sysctl").args(&["-n", "hw.memsize"]).output()
            .ok()
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .and_then(|s| s.trim().parse::<u64>().ok())
            .map(|b| (b / (1024 * 1024 * 1024)) as u8)
            .unwrap_or(8)
    }
}

// ── Uptime ────────────────────────────────────────────────────────────────────

fn get_uptime_minutes() -> u16 {
    #[cfg(target_os = "windows")]
    {
        let ms = unsafe { winapi::um::sysinfoapi::GetTickCount64() };
        (ms / 60_000) as u16
    }
    #[cfg(target_os = "linux")]
    {
        // /proc/uptime — first field is seconds
        std::fs::read_to_string("/proc/uptime")
            .ok()
            .and_then(|s| s.split_whitespace().next().and_then(|n| n.parse::<f64>().ok()))
            .map(|secs| (secs / 60.0) as u16)
            .unwrap_or(60)
    }
    #[cfg(target_os = "macos")]
    {
        use std::process::Command;
        // sysctl kern.boottime gives boot time; compute diff from now
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let boot = Command::new("sysctl")
            .args(&["-n", "kern.boottime"])
            .output()
            .ok()
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .and_then(|s| {
                // Format: "{ sec = 1720000000, usec = ... }"
                s.split(',').next()
                    .and_then(|p| p.split('=').nth(1))
                    .and_then(|n| n.trim().parse::<u64>().ok())
            })
            .unwrap_or(now.saturating_sub(3600));
        ((now.saturating_sub(boot)) / 60) as u16
    }
}

// ── Debugger detection ────────────────────────────────────────────────────────

fn detect_debugger() -> bool {
    #[cfg(target_os = "windows")]
    {
        // IsDebuggerPresent — direct API, no timing tricks
        (unsafe { winapi::um::debugapi::IsDebuggerPresent() }) != 0
    }
    #[cfg(target_os = "linux")]
    {
        // /proc/self/status: "TracerPid: 0" means no debugger
        std::fs::read_to_string("/proc/self/status")
            .map(|s| {
                s.lines()
                    .find(|l| l.starts_with("TracerPid:"))
                    .and_then(|l| l.split_whitespace().nth(1))
                    .and_then(|n| n.parse::<u32>().ok())
                    .map(|pid| pid != 0)
                    .unwrap_or(false)
            })
            .unwrap_or(false)
    }
    #[cfg(target_os = "macos")]
    {
        // P_TRACED flag in sysctl — no subprocess
        false // TODO: implement via sysctl KERN_PROC
    }
}

// ── Emulation/VM timing ───────────────────────────────────────────────────────

fn detect_emulation() -> bool {
    use std::time::Instant;
    // Consistent tight loop timing — emulators produce variance or acceleration
    let mut times = [0u128; 4];
    for t in times.iter_mut() {
        let s = Instant::now();
        let mut v: u64 = 1;
        for i in 1u64..50_000 {
            v = v.wrapping_mul(i).wrapping_add(1);
        }
        std::hint::black_box(v);
        *t = s.elapsed().as_micros();
    }
    let max = *times.iter().max().unwrap_or(&0);
    let min = *times.iter().min().unwrap_or(&1).max(&1);
    // Real hardware: max/min ratio <4. Emulators: >10.
    max / min > 8
}

// ── Screen width ──────────────────────────────────────────────────────────────

fn get_screen_width() -> u16 {
    #[cfg(target_os = "windows")]
    {
        unsafe { winapi::um::winuser::GetSystemMetrics(winapi::um::winuser::SM_CXSCREEN) as u16 }
    }
    #[cfg(target_os = "linux")]
    {
        // Check DISPLAY-less environment — if no X11, likely headless/sandbox
        if std::env::var("DISPLAY").is_err() { return 0; }
        // xrandr without spawning — check /sys instead
        std::fs::read_dir("/sys/class/drm")
            .ok()
            .and_then(|mut d| {
                d.find_map(|e| {
                    e.ok().and_then(|e| {
                        std::fs::read_to_string(e.path().join("modes")).ok()
                            .and_then(|m| m.lines().next()
                                .and_then(|l| l.split('x').next())
                                .and_then(|w| w.parse().ok()))
                    })
                })
            })
            .unwrap_or(1920)
    }
    #[cfg(target_os = "macos")]
    { 1920 } // TODO: system_profiler parsing
}

// ── Desktop/recent file counts ────────────────────────────────────────────────

fn count_desktop_files() -> usize {
    #[cfg(target_os = "windows")]
    {
        std::env::var("USERPROFILE").ok()
            .map(|p| std::path::Path::new(&p).join("Desktop"))
            .and_then(|d| std::fs::read_dir(d).ok())
            .map(|r| r.count())
            .unwrap_or(10)
    }
    #[cfg(target_os = "linux")]
    {
        std::env::var("HOME").ok()
            .map(|h| std::path::Path::new(&h).join("Desktop"))
            .and_then(|d| std::fs::read_dir(d).ok())
            .map(|r| r.count())
            .unwrap_or(5)
    }
    #[cfg(target_os = "macos")]
    {
        std::env::var("HOME").ok()
            .map(|h| std::path::Path::new(&h).join("Desktop"))
            .and_then(|d| std::fs::read_dir(d).ok())
            .map(|r| r.count())
            .unwrap_or(5)
    }
}

fn count_recent_files() -> usize {
    #[cfg(target_os = "windows")]
    {
        std::env::var("APPDATA").ok()
            .map(|a| std::path::Path::new(&a)
                .join("Microsoft").join("Windows").join("Recent"))
            .and_then(|d| std::fs::read_dir(d).ok())
            .map(|r| r.count())
            .unwrap_or(20)
    }
    #[cfg(not(target_os = "windows"))]
    { 20 } // Not applicable on Linux/macOS — use other signals
}

// ── Sandbox username ──────────────────────────────────────────────────────────

fn is_sandbox_username() -> bool {
    const SANDBOX_NAMES: &[&str] = &[
        "sandbox", "malware", "virus", "test", "sample", "analyst",
        "cuckoo", "tequila", "mill", "vmuser", "currentuser",
        "john", "jane", "user", "desktop", "maltest",
    ];
    let username = std::env::var("USERNAME")
        .or_else(|_| std::env::var("USER"))
        .unwrap_or_default()
        .to_lowercase();
    SANDBOX_NAMES.iter().any(|&n| username == n)
}

// ── Disk size ─────────────────────────────────────────────────────────────────

fn get_disk_size_gb() -> u16 {
    #[cfg(target_os = "windows")]
    {
        // GetDiskFreeSpaceExW on C:\ — no subprocess
        use winapi::um::fileapi::GetDiskFreeSpaceExW;
        use winapi::um::winnt::ULARGE_INTEGER;
        use std::ffi::OsStr;
        use std::os::windows::ffi::OsStrExt;
        let path: Vec<u16> = OsStr::new("C:\\\0").encode_wide().collect();
        let mut total: ULARGE_INTEGER = unsafe { std::mem::zeroed() };
        if unsafe { GetDiskFreeSpaceExW(path.as_ptr(), std::ptr::null_mut(), &mut total, std::ptr::null_mut()) } != 0 {
            return (unsafe { *total.QuadPart() } / (1024 * 1024 * 1024)) as u16;
        }
        256
    }
    #[cfg(target_os = "linux")]
    {
        // /proc/partitions — sum up major device sizes
        std::fs::read_to_string("/proc/partitions")
            .map(|s| {
                s.lines().filter_map(|l| {
                    let parts: Vec<&str> = l.split_whitespace().collect();
                    if parts.len() == 4 && !parts[3].contains("loop") {
                        parts[2].parse::<u64>().ok()
                    } else { None }
                }).max().unwrap_or(0) / (1024 * 1024) // KB → GB
            })
            .unwrap_or(256) as u16
    }
    #[cfg(target_os = "macos")]
    { 256 }
}

// ── Process count ─────────────────────────────────────────────────────────────

fn count_processes() -> usize {
    #[cfg(target_os = "linux")]
    {
        std::fs::read_dir("/proc")
            .map(|r| r.filter_map(Result::ok)
                .filter(|e| e.file_name().to_string_lossy().chars().all(|c| c.is_ascii_digit()))
                .count())
            .unwrap_or(50)
    }
    #[cfg(target_os = "windows")]
    {
        use winapi::um::tlhelp32::{CreateToolhelp32Snapshot, Process32FirstW,
            Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS};
        use winapi::shared::minwindef::FALSE;
        let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
        if snap.is_null() { return 50; }
        let mut count = 0usize;
        let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        if unsafe { Process32FirstW(snap, &mut entry) } != FALSE {
            loop {
                count += 1;
                if unsafe { Process32NextW(snap, &mut entry) } == FALSE { break; }
            }
        }
        unsafe { winapi::um::handleapi::CloseHandle(snap) };
        count
    }
    #[cfg(target_os = "macos")]
    { 80 }
}

// ── Mouse activity ────────────────────────────────────────────────────────────

fn detect_mouse_activity() -> bool {
    #[cfg(target_os = "windows")]
    {
        use winapi::um::winuser::{GetLastInputInfo, LASTINPUTINFO};
        let mut info = LASTINPUTINFO {
            cbSize: std::mem::size_of::<LASTINPUTINFO>() as u32,
            dwTime: 0,
        };
        if unsafe { GetLastInputInfo(&mut info) } != 0 {
            let now = unsafe { winapi::um::sysinfoapi::GetTickCount() };
            let idle_ms = now.wrapping_sub(info.dwTime);
            return idle_ms < 60_000; // moved in last 60s
        }
        false
    }
    #[cfg(not(target_os = "windows"))]
    { true } // Assume active on non-Windows
}

// ── Virtual GPU ───────────────────────────────────────────────────────────────

fn detect_virtual_gpu() -> bool {
    #[cfg(target_os = "windows")]
    {
        let path = "SYSTEM\\CurrentControlSet\\Enum\\DISPLAY";
        if let Ok(key) = winreg::RegKey::predef(winreg::enums::HKEY_LOCAL_MACHINE).open_subkey(path) {
            for subkey in key.enum_keys().flatten() {
                let lower = subkey.to_lowercase();
                if lower.contains("vmware") || lower.contains("virtualbox")
                    || lower.contains("virtual") || lower.contains("basic render") {
                    return true;
                }
            }
        }
        false
    }
    #[cfg(target_os = "linux")]
    {
        std::fs::read_to_string("/proc/driver/nvidia/version").is_err()
            && !std::path::Path::new("/dev/dri/card0").exists()
    }
    #[cfg(target_os = "macos")]
    { false }
}

// ── CPUID hypervisor bit ──────────────────────────────────────────────────────

fn detect_hypervisor_cpuid() -> bool {
    // CPUID leaf 1, ECX bit 31 = hypervisor present
    #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
    {
        let ecx: u32;
        unsafe {
            std::arch::asm!(
                "push rbx",   // save callee-saved
                "cpuid",
                "pop rbx",
                inout("eax") 1u32 => _,
                out("ecx") ecx,
                out("edx") _,
                options(nostack)
            );
        }
        (ecx >> 31) & 1 == 1
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "x86")))]
    { false }
}

// ── Browser history ───────────────────────────────────────────────────────────

fn count_browser_history() -> usize {
    #[cfg(target_os = "windows")]
    {
        let appdata = std::env::var("LOCALAPPDATA").unwrap_or_default();
        let chrome_history = std::path::Path::new(&appdata)
            .join("Google\\Chrome\\User Data\\Default\\History");
        let edge_history = std::path::Path::new(&appdata)
            .join("Microsoft\\Edge\\User Data\\Default\\History");
        // Just check existence — size approximates history count
        let chrome_size = std::fs::metadata(&chrome_history).map(|m| m.len()).unwrap_or(0);
        let edge_size = std::fs::metadata(&edge_history).map(|m| m.len()).unwrap_or(0);
        ((chrome_size + edge_size) / 1024) as usize // KB as proxy for entry count
    }
    #[cfg(target_os = "linux")]
    {
        let home = std::env::var("HOME").unwrap_or_default();
        let chrome = std::path::Path::new(&home)
            .join(".config/google-chrome/Default/History");
        std::fs::metadata(&chrome).map(|m| (m.len() / 1024) as usize).unwrap_or(0)
    }
    #[cfg(target_os = "macos")]
    { 0 }
}

// ── Font count ────────────────────────────────────────────────────────────────

fn count_installed_fonts() -> usize {
    #[cfg(target_os = "windows")]
    {
        let path = "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Fonts";
        winreg::RegKey::predef(winreg::enums::HKEY_LOCAL_MACHINE)
            .open_subkey(path).ok()
            .map(|k| k.enum_values().count())
            .unwrap_or(200)
    }
    #[cfg(target_os = "linux")]
    {
        std::fs::read_dir("/usr/share/fonts")
            .map(|d| d.count())
            .unwrap_or(50)
    }
    #[cfg(target_os = "macos")]
    { 100 }
}

// ── Sandbox registry artifacts ────────────────────────────────────────────────

fn detect_sandbox_registry() -> bool {
    #[cfg(target_os = "windows")]
    {
        const ARTIFACTS: &[&str] = &[
            "SOFTWARE\\VMware, Inc.\\VMware Tools",
            "SOFTWARE\\Oracle\\VirtualBox Guest Additions",
            "SYSTEM\\CurrentControlSet\\Services\\VBoxGuest",
            "SYSTEM\\CurrentControlSet\\Services\\vboxsf",
            "SOFTWARE\\Cuckoo",
        ];
        ARTIFACTS.iter().any(|path| {
            winreg::RegKey::predef(winreg::enums::HKEY_LOCAL_MACHINE)
                .open_subkey(path)
                .is_ok()
        })
    }
    #[cfg(not(target_os = "windows"))]
    {
        // Check for known VM kernel modules
        std::fs::read_to_string("/proc/modules")
            .map(|m| m.contains("vboxguest") || m.contains("vmw_vmci"))
            .unwrap_or(false)
    }
}
