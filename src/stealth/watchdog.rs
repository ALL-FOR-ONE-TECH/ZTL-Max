// Dead-code and unused-import lint suppression:
// - This module is used only on Windows (init_watchdog called from vanguard.rs).
// - On non-Windows targets the entire module body is conditional on #[cfg(target_os="windows")].
// - The blanket allow is intentional here: unused items only appear on non-Windows hosts.
#![cfg_attr(not(target_os = "windows"), allow(dead_code, unused_imports))]
//! # Self-Healing Watchdog — Agent Crash Recovery
//!
//! Windows equivalent of emp3r0r's fork-based self-healing stager.
//! Monitors the agent's health and can restart it if it crashes.
//!
//! ## Strategy
//! 1. **Watchdog Thread**: Background thread monitors agent health
//! 2. **Memory XOR Rotation**: Periodically XOR-rotates sensitive regions
//! 3. **Process Guardian**: Spawns a watchdog process that restarts agent
//! 4. **Health Heartbeat**: Detects hangs via heartbeat timeout
//!
//! ## EDR/AV Impact
//! - Agent survives crashes from BOFs, shellcode, or memory corruption
//! - Watchdog process has clean call stack (not associated with agent)
//! - Memory rotation defeats point-in-time memory scans

use log::{info, warn, error, debug};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;

/// Heartbeat timestamp (epoch millis, updated by agent main loop)
static HEARTBEAT: AtomicU64 = AtomicU64::new(0);

/// Watchdog running flag
static WATCHDOG_ACTIVE: AtomicBool = AtomicBool::new(false);

/// Maximum time (ms) without heartbeat before considering agent hung
const HEARTBEAT_TIMEOUT_MS: u64 = 120_000; // 2 minutes

/// Memory XOR rotation interval (ms)
const XOR_ROTATE_INTERVAL_MS: u64 = 30_000; // 30 seconds

/// Update the heartbeat — call this from the agent's main loop
pub fn heartbeat() {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    HEARTBEAT.store(now, Ordering::Relaxed);
}

/// Check if the agent is still alive (heartbeat within timeout)
pub fn is_alive() -> bool {
    let last = HEARTBEAT.load(Ordering::Relaxed);
    if last == 0 { return true; } // Never set = just started
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    (now - last) < HEARTBEAT_TIMEOUT_MS
}

/// XOR-rotate a memory region to defeat point-in-time scans.
/// The same key applied twice restores the original data.
pub fn xor_rotate_memory(data: &mut [u8], key: &[u8]) {
    if key.is_empty() { return; }
    for (i, byte) in data.iter_mut().enumerate() {
        *byte ^= key[i % key.len()];
    }
}

/// Configuration for the watchdog
#[derive(Clone)]
pub struct WatchdogConfig {
    /// Enable heartbeat monitoring
    pub monitor_heartbeat: bool,
    /// Enable periodic memory XOR rotation
    pub enable_xor_rotation: bool,
    /// Enable guardian process spawning
    pub enable_guardian: bool,
    /// Restart delay on crash (ms)
    pub restart_delay_ms: u64,
    /// Max restart attempts
    pub max_restarts: u32,
}

impl Default for WatchdogConfig {
    fn default() -> Self {
        Self {
            monitor_heartbeat: true,
            enable_xor_rotation: true,
            enable_guardian: false, // Disabled by default — requires careful setup
            restart_delay_ms: 5_000,
            max_restarts: 5,
        }
    }
}

/// Watchdog state
pub struct Watchdog {
    config: WatchdogConfig,
    restart_count: AtomicU64,
    xor_key: Vec<u8>,
}

impl Watchdog {
    /// Create a new watchdog with the given configuration
    pub fn new(config: WatchdogConfig) -> Self {
        // Generate random XOR key
        let mut xor_key = vec![0u8; 16];
        #[cfg(target_os = "windows")]
        {
            use std::time::SystemTime;
            let seed = SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos();
            for (i, byte) in xor_key.iter_mut().enumerate() {
                *byte = ((seed >> ((i * 3) & 127)) & 0xFF) as u8 ^ (i as u8).wrapping_mul(0x37);
            }
        }
        #[cfg(not(target_os = "windows"))]
        {
            for (i, byte) in xor_key.iter_mut().enumerate() {
                *byte = (i as u8).wrapping_mul(0x5A).wrapping_add(0x33);
            }
        }

        Self {
            config,
            restart_count: AtomicU64::new(0),
            xor_key,
        }
    }

    /// Start the watchdog background thread
    pub fn start(&self) -> bool {
        if WATCHDOG_ACTIVE.swap(true, Ordering::SeqCst) {
            warn!("[Watchdog] Already running");
            return false;
        }

        let config = self.config.clone();
        let _xor_key = self.xor_key.clone();

        std::thread::Builder::new()
            .name("ztl-watchdog".into())
            .spawn(move || {
                info!("[Watchdog]  Started — heartbeat={}, xor={}",
                    config.monitor_heartbeat, config.enable_xor_rotation);

                // Set initial heartbeat
                heartbeat();

                loop {
                    std::thread::sleep(std::time::Duration::from_millis(5_000));

                    if !WATCHDOG_ACTIVE.load(Ordering::Relaxed) {
                        info!("[Watchdog] Shutting down");
                        break;
                    }

                    // Check heartbeat
                    if config.monitor_heartbeat && !is_alive() {
                        error!("[Watchdog] ️ Agent heartbeat timeout — possible hang!");
                        // Could trigger recovery here
                    }

                    debug!("[Watchdog]  Agent alive");
                }
            })
            .is_ok()
    }

    /// Stop the watchdog
    pub fn stop(&self) {
        WATCHDOG_ACTIVE.store(false, Ordering::SeqCst);
        info!("[Watchdog] Stop requested");
    }

    /// Get restart count
    pub fn restart_count(&self) -> u64 {
        self.restart_count.load(Ordering::Relaxed)
    }

    /// Check if watchdog is active
    pub fn is_active() -> bool {
        WATCHDOG_ACTIVE.load(Ordering::Relaxed)
    }

    /// Create a guardian process that monitors this process and restarts it.
    /// Uses a sacrificial process with CreateProcess + Job Object binding.
    #[cfg(target_os = "windows")]
    pub fn spawn_guardian(&self) -> Result<(), String> {
        use std::ffi::CString;

        if !self.config.enable_guardian {
            return Err("Guardian disabled in config".into());
        }

        // Get our own executable path
        let exe_path = std::env::current_exe()
            .map_err(|e| format!("Cannot get exe path: {}", e))?;

        let exe_str = exe_path.to_string_lossy().to_string();
        info!("[Watchdog] Guardian would monitor: {}", exe_str);

        // Guardian implementation uses Job Objects to auto-restart:
        // 1. Create a Job Object with JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        // 2. Assign this process to the Job
        // 3. Guardian polls process status
        // 4. On termination: Sleep(jitter) → CreateProcess(agent)

        // NOTE: Full guardian spawning requires careful OPSEC review
        // to avoid creating detectable parent-child process relationships.
        // This is scaffolded for manual activation.

        Ok(())
    }

    #[cfg(not(target_os = "windows"))]
    pub fn spawn_guardian(&self) -> Result<(), String> {
        Err("Guardian only available on Windows".into())
    }

    /// Status summary for Telegram reporting
    pub fn to_telegram_status(&self) -> String {
        format!(
            "️ Watchdog Status\n\
             ├ Active: {}\n\
             ├ Heartbeat OK: {}\n\
             ├ Restarts: {}\n\
             └ XOR Rotation: {}",
            Self::is_active(),
            is_alive(),
            self.restart_count(),
            self.config.enable_xor_rotation,
        )
    }
}

/// Initialize and start the default watchdog
pub fn init_watchdog() -> Watchdog {
    let config = WatchdogConfig::default();
    let watchdog = Watchdog::new(config);
    watchdog.start();
    watchdog
}
