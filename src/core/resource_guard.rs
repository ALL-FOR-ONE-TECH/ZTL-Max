//! # Resource Guardian — Ultra-Low Footprint Mode
//!
//! Monitors ZTL's own RAM and CPU usage and dynamically backs off heavy
//! operations when the system is under pressure. Designed for deployment on
//! constrained field hardware (Raspberry Pi 4, ruggedized tablets, etc.)
//!
//! ## What it controls
//!
//! | Resource          | Normal        | Constrained      | Critical        |
//! |-------------------|---------------|------------------|-----------------|
//! | Backup interval   | 5 min         | 15 min           | Suspended       |
//! | Heartbeat freq    | 5 min         | 10 min           | 15 min          |
//! | DLP scan depth    | All patterns  | Reduced (5 top)  | Passthrough warn|
//! | Chat log buffer   | 128 KB        | 16 KB            | 4 KB            |
//! | Log level         | INFO          | WARN             | ERROR only      |
//! | Tokio threads     | All cores     | 2 threads        | 1 thread        |
//!
//! ## Activation
//! ```
//! ZTL_MAX_RAM_MB=64            # Trigger constrained at > 64 MB RSS
//! ZTL_MAX_CPU_PCT=20           # Trigger constrained at > 20% average CPU
//! ZTL_RESOURCE_MODE=auto       # auto | normal | constrained | minimal
//! ```

use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Mutex as StdMutex;
use std::time::Duration;
use log::{info, warn, debug};
use once_cell::sync::Lazy;
use serde::Serialize;
use sysinfo::{System, SystemExt, ProcessExt, Pid};

/// Cached sysinfo System — initialised once, refreshed on each poll.
/// Avoids the overhead of `System::new()` every 30 seconds.
static SYS: Lazy<StdMutex<System>> = Lazy::new(|| StdMutex::new(System::new()));

// ─── Resource Mode ────────────────────────────────────────────────────────────

/// Current operational resource mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[repr(u8)]
pub enum ResourceMode {
    /// No restrictions — full performance. Use on capable hardware.
    Normal      = 0,
    /// Moderate reduction. Suitable for < 512 MB RAM systems.
    Constrained = 1,
    /// Minimal mode — all non-essential features suspended.
    /// Target: Raspberry Pi 4 with 512 MB, or low-battery scenario.
    Minimal     = 2,
}

impl ResourceMode {
    pub fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Constrained,
            2 => Self::Minimal,
            _ => Self::Normal,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Normal      => "NORMAL",
            Self::Constrained => "CONSTRAINED",
            Self::Minimal     => "MINIMAL",
        }
    }

    /// Backup interval in seconds for this mode.
    pub fn backup_interval_secs(&self) -> u64 {
        match self {
            Self::Normal      => 300,
            Self::Constrained => 900,
            Self::Minimal     => 0, // suspended
        }
    }

    /// Heartbeat interval in seconds.
    pub fn heartbeat_interval_secs(&self) -> u64 {
        match self {
            Self::Normal      => 300,
            Self::Constrained => 600,
            Self::Minimal     => 900,
        }
    }

    /// Maximum number of DLP patterns to run in this mode.
    pub fn dlp_pattern_limit(&self) -> usize {
        match self {
            Self::Normal      => usize::MAX,
            Self::Constrained => 8,
            Self::Minimal     => 3,
        }
    }

    /// Max chat buffer size in bytes before we flush.
    pub fn chat_buffer_bytes(&self) -> usize {
        match self {
            Self::Normal      => 128 * 1024,
            Self::Constrained => 16 * 1024,
            Self::Minimal     => 4 * 1024,
        }
    }
}

// ─── Global Mode Atom ────────────────────────────────────────────────────────

static CURRENT_MODE: AtomicU8 = AtomicU8::new(0);

/// Get the current resource mode.
#[inline(always)]
pub fn current_mode() -> ResourceMode {
    ResourceMode::from_u8(CURRENT_MODE.load(Ordering::Relaxed))
}

/// Force a specific mode (e.g., from CLI argument or remote command).
pub fn set_mode(mode: ResourceMode) {
    CURRENT_MODE.store(mode as u8, Ordering::Relaxed);
    warn!("[RESOURCE] Mode forced to {}", mode.as_str());
}

// ─── Thresholds ───────────────────────────────────────────────────────────────

pub struct ResourceThresholds {
    /// RSS above this (bytes) → Constrained mode.
    pub constrained_ram_bytes: u64,
    /// RSS above this (bytes) → Minimal mode.
    pub minimal_ram_bytes: u64,
    /// CPU % above this → Constrained mode (0-100).
    pub constrained_cpu_pct: f32,
    /// CPU % above this → Minimal mode.
    pub minimal_cpu_pct: f32,
}

impl Default for ResourceThresholds {
    fn default() -> Self {
        let max_ram_mb: u64 = std::env::var("ZTL_MAX_RAM_MB")
            .ok().and_then(|v| v.parse().ok()).unwrap_or(128);
        let max_cpu: f32 = std::env::var("ZTL_MAX_CPU_PCT")
            .ok().and_then(|v| v.parse().ok()).unwrap_or(30.0);

        Self {
            constrained_ram_bytes: max_ram_mb * 1024 * 1024,
            minimal_ram_bytes:     max_ram_mb * 1024 * 1024 * 3 / 2,
            constrained_cpu_pct:   max_cpu,
            minimal_cpu_pct:       max_cpu * 1.5,
        }
    }
}

// ─── Stats ────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize)]
pub struct ResourceStats {
    pub rss_bytes:      u64,
    pub rss_mb:         f64,
    pub cpu_pct:        f32,
    pub mode:           &'static str,
    pub thread_count:   usize,
    pub uptime_secs:    u64,
}

/// Collect current process resource stats using the cached sysinfo handle.
pub fn collect_stats() -> ResourceStats {
    let pid = Pid::from(std::process::id() as usize);

    let (rss_bytes, cpu_pct) = {
        let mut sys = SYS.lock().unwrap_or_else(|p| p.into_inner());
        sys.refresh_process(pid); // cheap — only refreshes this PID
        if let Some(proc) = sys.process(pid) {
            // sysinfo >= 0.29 returns bytes directly on all platforms
            (proc.memory(), proc.cpu_usage())
        } else {
            (0, 0.0)
        }
    };

    ResourceStats {
        rss_bytes,
        rss_mb: rss_bytes as f64 / 1_048_576.0,
        cpu_pct,
        mode:   current_mode().as_str(),
        thread_count: num_cpus::get(),
        uptime_secs: uptime_secs(),
    }
}

// ─── Monitor Loop ─────────────────────────────────────────────────────────────

/// Start the background resource monitor.
/// Checks every 30 seconds and adjusts `CURRENT_MODE` automatically.
pub async fn start_resource_monitor(thresholds: Arc<ResourceThresholds>) {
    // Respect explicit override from env var — set the initial mode, then
    // continue into the monitoring loop so dynamic changes are still tracked.
    if let Ok(mode_str) = std::env::var("ZTL_RESOURCE_MODE") {
        match mode_str.to_lowercase().as_str() {
            "constrained" => set_mode(ResourceMode::Constrained),
            "minimal"     => set_mode(ResourceMode::Minimal),
            "normal"      => set_mode(ResourceMode::Normal),
            _ => {} // auto — fall through
        }
    }

    info!("[RESOURCE] Monitor started — auto mode (check every 30s)");

    loop {
        tokio::time::sleep(Duration::from_secs(30)).await;

        let stats = collect_stats();
        debug!("[RESOURCE] RSS: {:.1} MB, CPU: {:.1}%, mode: {}",
            stats.rss_mb, stats.cpu_pct, stats.mode);

        let new_mode = if stats.rss_bytes > thresholds.minimal_ram_bytes
            || stats.cpu_pct > thresholds.minimal_cpu_pct
        {
            ResourceMode::Minimal
        } else if stats.rss_bytes > thresholds.constrained_ram_bytes
            || stats.cpu_pct > thresholds.constrained_cpu_pct
        {
            ResourceMode::Constrained
        } else {
            ResourceMode::Normal
        };

        let current = current_mode();
        if new_mode != current {
            warn!("[RESOURCE] Mode change: {} → {} (RSS: {:.1} MB, CPU: {:.1}%)",
                current.as_str(), new_mode.as_str(), stats.rss_mb, stats.cpu_pct);
            CURRENT_MODE.store(new_mode as u8, Ordering::Relaxed);
        }
    }
}

// ─── Startup Optimization ────────────────────────────────────────────────────

/// Apply OS-level resource limits at startup.
/// Call this before spawning any async tasks.
pub fn apply_startup_optimizations() {
    info!("[RESOURCE] Applying startup optimizations...");

    // Check mode from env var
    if let Ok(mode_str) = std::env::var("ZTL_RESOURCE_MODE") {
        match mode_str.to_lowercase().as_str() {
            "constrained" => set_mode(ResourceMode::Constrained),
            "minimal"     => set_mode(ResourceMode::Minimal),
            _ => {}
        }
    }

    // Trim memory (release freed pages back to OS immediately)
    trim_memory();

    info!("[RESOURCE] Startup mode: {}", current_mode().as_str());
}

/// Force the allocator to release free pages back to the OS.
/// Equivalent to `malloc_trim(0)` on Linux (glibc).
pub fn trim_memory() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    unsafe {
        extern "C" { fn malloc_trim(pad: usize) -> i32; }
        malloc_trim(0);
    }
    // On Windows and Musl/macOS, the heap manager handles this automatically or it is not supported.
}

// ─── HTTP Handler ─────────────────────────────────────────────────────────────

use actix_web::{get, HttpRequest, HttpResponse, Responder};
use crate::file_operations::file_server::is_authenticated;

/// GET /api/resource-stats — returns current resource usage JSON (admin only).
#[get("/api/resource-stats")]
pub async fn resource_stats_handler(req: HttpRequest) -> impl Responder {
    if !is_authenticated(&req).await {
        return HttpResponse::Unauthorized().body("Unauthorized");
    }
    let stats = collect_stats();
    HttpResponse::Ok().json(stats)
}

// ─── Helpers ─────────────────────────────────────────────────────────────────

static STARTED_AT: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();

pub fn init_uptime() {
    STARTED_AT.get_or_init(std::time::Instant::now);
}

fn uptime_secs() -> u64 {
    STARTED_AT.get()
        .map(|t| t.elapsed().as_secs())
        .unwrap_or(0)
}

// ─── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mode_transitions_from_u8() {
        assert_eq!(ResourceMode::from_u8(0), ResourceMode::Normal);
        assert_eq!(ResourceMode::from_u8(1), ResourceMode::Constrained);
        assert_eq!(ResourceMode::from_u8(2), ResourceMode::Minimal);
        assert_eq!(ResourceMode::from_u8(99), ResourceMode::Normal); // unknown → Normal
    }

    #[test]
    fn backup_interval_decreases_with_pressure() {
        assert!(ResourceMode::Constrained.backup_interval_secs() >
                ResourceMode::Normal.backup_interval_secs());
        assert_eq!(ResourceMode::Minimal.backup_interval_secs(), 0);
    }

    #[test]
    fn dlp_limit_decreases_with_pressure() {
        assert!(ResourceMode::Normal.dlp_pattern_limit() >
                ResourceMode::Constrained.dlp_pattern_limit());
        assert!(ResourceMode::Constrained.dlp_pattern_limit() >
                ResourceMode::Minimal.dlp_pattern_limit());
    }

    #[test]
    fn set_and_get_mode() {
        set_mode(ResourceMode::Constrained);
        assert_eq!(current_mode(), ResourceMode::Constrained);
        set_mode(ResourceMode::Normal); // restore
        assert_eq!(current_mode(), ResourceMode::Normal);
    }

    #[test]
    fn chat_buffer_minimal_is_smaller() {
        assert!(ResourceMode::Minimal.chat_buffer_bytes() <
                ResourceMode::Normal.chat_buffer_bytes());
    }
}
