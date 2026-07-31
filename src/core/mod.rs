//! Core application logic and configuration
//! 
//! This module contains the fundamental components of ZTL:
//! - Configuration management
//! - Server setup and initialization
//! - Resource guardian (ultra-low footprint mode)
//! - Boot display (first-run installation status logger)

pub mod config;
pub mod resource_guard;
pub mod boot_display;
