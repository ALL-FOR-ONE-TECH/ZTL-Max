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
