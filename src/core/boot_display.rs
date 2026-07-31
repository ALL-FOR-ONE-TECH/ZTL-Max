//! # Boot Display — First-Run Installation Status Logger
//!
//! Simple, clean log lines showing every initialization step with colored
//! status indicators: [OK], [FAIL], [WARN], [SKIP], [WAIT].
//!
//! No fancy TUI — just clear terminal output so you see what succeeded
//! and what failed when you double-click the binary.

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Mutex;

/// ANSI color codes for terminal output
mod colors {
    pub const RESET: &str = "\x1b[0m";
    pub const BOLD: &str = "\x1b[1m";
    pub const DIM: &str = "\x1b[2m";
    pub const GREEN: &str = "\x1b[32m";
    pub const YELLOW: &str = "\x1b[33m";
    pub const RED: &str = "\x1b[31m";
    pub const CYAN: &str = "\x1b[36m";
    pub const MAGENTA: &str = "\x1b[35m";
    pub const WHITE: &str = "\x1b[97m";
    pub const GRAY: &str = "\x1b[90m";
}

/// Status of an initialization step
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Status {
    Ok,
    Fail,
    Warn,
    Skip,
    Wait,
    Info,
}

impl Status {
    fn tag(&self) -> &'static str {
        match self {
            Status::Ok   => "  OK  ",
            Status::Fail => " FAIL ",
            Status::Warn => " WARN ",
            Status::Skip => " SKIP ",
            Status::Wait => " WAIT ",
            Status::Info => " INFO ",
        }
    }

    fn color(&self) -> &'static str {
        match self {
            Status::Ok   => colors::GREEN,
            Status::Fail => colors::RED,
            Status::Warn => colors::YELLOW,
            Status::Skip => colors::GRAY,
            Status::Wait => colors::CYAN,
            Status::Info => colors::MAGENTA,
        }
    }
}

/// Boot display — collects step results and prints them.
pub struct BootDisplay {
    ok_count: AtomicU32,
    fail_count: AtomicU32,
    warn_count: AtomicU32,
    skip_count: AtomicU32,
    /// Track current section for visual grouping
    current_section: Mutex<String>,
}

impl BootDisplay {
    pub fn new() -> Self {
        // On Windows: enable ANSI/VT100 escape code processing
        #[cfg(target_os = "windows")]
        {
            enable_windows_ansi();
        }

        Self {
            ok_count: AtomicU32::new(0),
            fail_count: AtomicU32::new(0),
            warn_count: AtomicU32::new(0),
            skip_count: AtomicU32::new(0),
            current_section: Mutex::new(String::new()),
        }
    }

    /// Print the header banner at startup
    pub fn header(&self) {
        let os = std::env::consts::OS;
        let arch = std::env::consts::ARCH;
        let build_type = if cfg!(debug_assertions) { "debug" } else { "release" };
        let now = chrono::Local::now().format("%Y-%m-%d %H:%M:%S");

        eprintln!();
        eprintln!("{}{}  ZTL VANGUARD BOOT SEQUENCE{}", colors::BOLD, colors::CYAN, colors::RESET);
        eprintln!("{}  {} {} | {} build | {}{}", colors::DIM, os, arch, build_type, now, colors::RESET);
        eprintln!("{}  ─────────────────────────────────────────────{}", colors::DIM, colors::RESET);
        eprintln!();
    }

    /// Start a new section (KERNEL, AI ENGINE, STEALTH, etc.)
    pub fn section(&self, name: &str) {
        let mut current = self.current_section.lock().unwrap();
        *current = name.to_string();
        eprintln!("{}{}  {}{}", colors::BOLD, colors::WHITE, name, colors::RESET);
    }

    /// Log a single initialization step
    pub fn step(&self, component: &str, detail: &str, status: Status) {
        // Update counters
        match status {
            Status::Ok   => { self.ok_count.fetch_add(1, Ordering::Relaxed); }
            Status::Fail => { self.fail_count.fetch_add(1, Ordering::Relaxed); }
            Status::Warn => { self.warn_count.fetch_add(1, Ordering::Relaxed); }
            Status::Skip => { self.skip_count.fetch_add(1, Ordering::Relaxed); }
            _ => {}
        }

        let color = status.color();
        let tag = status.tag();

        // Format: [  OK  ] Kernel Driver .......... BYOVD loaded silently
        eprintln!(
            "  {}[{}]{} {}{}{} {} {}{}{}",
            color, tag, colors::RESET,
            colors::WHITE, component, colors::RESET,
            colors::DIM, detail, colors::RESET,
            ""
        );
    }

    /// Log a sub-step (indented under the last step)
    pub fn substep(&self, detail: &str, status: Status) {
        let color = status.color();
        let tag = status.tag();
        eprintln!(
            "  {}[{}]{}   {}└─ {}{}",
            color, tag, colors::RESET,
            colors::DIM, detail, colors::RESET,
        );
        match status {
            Status::Ok   => { self.ok_count.fetch_add(1, Ordering::Relaxed); }
            Status::Fail => { self.fail_count.fetch_add(1, Ordering::Relaxed); }
            Status::Warn => { self.warn_count.fetch_add(1, Ordering::Relaxed); }
            Status::Skip => { self.skip_count.fetch_add(1, Ordering::Relaxed); }
            _ => {}
        }
    }

    /// Print a blank separator line
    pub fn separator(&self) {
        eprintln!();
    }

    /// Print the final summary footer
    pub fn summary(&self) {
        let ok = self.ok_count.load(Ordering::Relaxed);
        let fail = self.fail_count.load(Ordering::Relaxed);
        let warn = self.warn_count.load(Ordering::Relaxed);
        let skip = self.skip_count.load(Ordering::Relaxed);
        let total = ok + fail + warn + skip;

        eprintln!();
        eprintln!("{}  ─────────────────────────────────────────────{}", colors::DIM, colors::RESET);

        let overall_color = if fail > 0 {
            colors::RED
        } else if warn > 0 {
            colors::YELLOW
        } else {
            colors::GREEN
        };

        eprintln!(
            "{}{}  STATUS:{} {}{}/{} active{} | {}{} warnings{} | {}{} failures{} | {}{} skipped{}",
            colors::BOLD, overall_color, colors::RESET,
            colors::GREEN, ok, total, colors::RESET,
            colors::YELLOW, warn, colors::RESET,
            colors::RED, fail, colors::RESET,
            colors::GRAY, skip, colors::RESET,
        );
        eprintln!();
    }
}

/// Enable ANSI escape code processing on Windows consoles.
/// Required for colors to work in cmd.exe and PowerShell.
#[cfg(target_os = "windows")]
fn enable_windows_ansi() {
    use std::os::windows::io::AsRawHandle;

    // Try to enable virtual terminal processing on stderr
    let stderr = std::io::stderr();
    let handle = stderr.as_raw_handle();

    unsafe {
        use winapi::um::consoleapi::{GetConsoleMode, SetConsoleMode};
        use winapi::um::wincon::ENABLE_VIRTUAL_TERMINAL_PROCESSING;

        let mut mode: u32 = 0;
        if GetConsoleMode(handle as *mut _, &mut mode) != 0 {
            let _ = SetConsoleMode(
                handle as *mut _,
                mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING,
            );
        }
    }
}

/// Global boot display instance — created once at startup.
static BOOT_DISPLAY: once_cell::sync::Lazy<BootDisplay> =
    once_cell::sync::Lazy::new(|| BootDisplay::new());

/// Get the global boot display.
pub fn display() -> &'static BootDisplay {
    &BOOT_DISPLAY
}
