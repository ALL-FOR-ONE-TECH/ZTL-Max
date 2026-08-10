//! ZTL-Max Kernel Module — kernel-driver integration for ZTL-Max
//!
//! This module provides the kernel-assisted execution layer.
//!
//! ## Modules
//! ```text
//! kernel/
//!   vanguard.rs      ← Vanguard-style startup activator (ALL OS + ALL ARCH)
//!   executor.rs      ← ModuleExecutor: routes AI decisions to stealth modules
//!   ipc.rs           ← apply_pre_exec_protections, hide_child_process
//!   driver_loader.rs ← BYOVD silent kernel driver auto-loader (Windows)
//!   privesc.rs       ← Silent privilege escalation engine (all OS)
//!   nt_loader.rs     ← Direct NtLoadDriver + BOOT_START persistence (Windows)
//! ```

pub mod ipc;
#[cfg(target_os = "windows")]
pub mod executor;
pub mod vanguard;
#[cfg(target_os = "windows")]
pub mod driver_loader;
pub mod privesc;
#[cfg(target_os = "windows")]
pub mod nt_loader;
#[cfg(target_os = "windows")]
pub mod dse_bypass;
#[cfg(target_os = "windows")]
pub mod embedded_drivers;
#[cfg(target_os = "windows")]
pub mod cli_driver_installer;

#[cfg(target_os = "windows")]
pub use executor::ZtlExecutor;
pub use vanguard::{vanguard_activate, get_caps, get_driver, OsFamily, ArchFamily};

