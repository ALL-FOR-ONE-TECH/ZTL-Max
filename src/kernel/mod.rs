//! ZTL-Max Kernel Module — kernel-driver integration for ZTL-Max
//!
//! This module provides the kernel-assisted execution layer that wraps the
//! `ModuleExecutor` trait from `ztl_ai::controller`. When a kernel driver
//! is loaded, each evasion module gets a "kernel-assisted" variant that uses
//! DKOM, ETW patching, and EDR intercepts to dramatically lower detection risk.
//!
//! ## Architecture
//! ```text
//! AIController::execute_evasion_sequence()
//!      ↓
//! ZtlExecutor::execute_with_kernel(module, env, driver)   ← this module
//!      ├── driver.caps.dkom_available → hide_self() first
//!      ├── driver.caps.etw_patch_available → patch_etw(edr_vendor)
//!      └── run module in kernel-protected context
//! ```

pub mod ipc;
pub mod executor;

pub use executor::ZtlExecutor;
