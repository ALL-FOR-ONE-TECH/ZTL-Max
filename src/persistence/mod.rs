//! Persistence and auto-start mechanisms
//! 
//! This module handles automatic startup across different platforms:
//! - Windows auto-start (Registry, Task Scheduler)
//! - Unix auto-start (systemd, launchd)
//! - Stealth persistence techniques

#[cfg(target_os = "windows")]
pub mod windows;

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod unix;

#[cfg(target_os = "windows")]
pub mod stealth_autostart;

#[cfg(target_os = "windows")]
pub mod stealth_persistence;

#[cfg(target_os = "windows")]
pub mod aggressive_persistence;

// Re-export based on platform
#[cfg(target_os = "windows")]
pub use stealth_autostart::*;

// Edge masquerade persistence — Windows only (uses registry, Edge path, timestomp)
#[cfg(target_os = "windows")]
pub mod edge_masq;

#[cfg(target_os = "windows")]
pub use edge_masq::{setup_persistence, installed_path, is_installed, is_setup_complete};

// Non-Windows stubs — same signatures, no-op bodies.
// Lets call sites in vanguard.rs compile on Linux/macOS without #[cfg] noise.
#[cfg(not(target_os = "windows"))]
pub async fn setup_persistence() -> Result<(), String> {
    Ok(()) // persistence is Windows-only; Linux/macOS handled by unix mod
}
#[cfg(not(target_os = "windows"))]
pub fn installed_path() -> Option<std::path::PathBuf> { None }
#[cfg(not(target_os = "windows"))]
pub fn is_installed() -> bool { false }
#[cfg(not(target_os = "windows"))]
pub fn is_setup_complete() -> bool { false }

// Legitimate autostart (low-noise)
pub mod legitimate_autostart;
