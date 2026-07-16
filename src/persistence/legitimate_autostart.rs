#![cfg(target_os = "windows")]
//! Legitimate Autostart Installation
//! 
//! This module implements autostart in a way that appears completely legitimate
//! to antivirus software. It uses standard Windows mechanisms that normal
//! desktop applications use.

use std::path::PathBuf;
use std::fs;
use winreg::RegKey;
use winreg::enums::*;
use log::{info, error};

/// Install autostart using only legitimate, AV-friendly methods
/// 
/// This function:
/// 1. Uses standard Registry Run key (like normal apps)
/// 2. Uses the CURRENT executable path (no copying)
/// 3. Uses a friendly, descriptive name
/// 4. Does NOT hide or obfuscate anything
pub fn install_legitimate_autostart() -> Result<(), Box<dyn std::error::Error>> {
    info!("Installing legitimate autostart entry...");
    
    // Get the current executable path
    let exe_path = std::env::current_exe()?;
    let exe_path_str = exe_path.to_string_lossy().to_string();
    
    info!("Executable path: {}", exe_path_str);
    
    // Open the Registry Run key (user-level, no admin required)
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let run_key = hkcu.open_subkey_with_flags(
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        KEY_WRITE
    )?;
    
    // Use a friendly, legitimate-sounding name
    // This appears as a normal application in Task Manager startup tab
    let app_name = "ZTL";
    
    // Set the registry value
    run_key.set_value(app_name, &exe_path_str)?;
    
    info!(" Autostart installed successfully");
    info!("   Name: {}", app_name);
    info!("   Path: {}", exe_path_str);
    info!("   Location: HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run");
    
    Ok(())
}

/// Remove the autostart entry
pub fn remove_legitimate_autostart() -> Result<(), Box<dyn std::error::Error>> {
    info!("Removing autostart entry...");
    
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let run_key = hkcu.open_subkey_with_flags(
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        KEY_WRITE
    )?;
    
    let app_name = "ZTL File Transfer Service";
    
    match run_key.delete_value(app_name) {
        Ok(_) => {
            info!(" Autostart removed successfully");
            Ok(())
        },
        Err(e) => {
            error!("Failed to remove autostart: {}", e);
            Err(Box::new(e))
        }
    }
}

/// Check if autostart is currently installed
pub fn is_autostart_installed() -> bool {
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    
    match hkcu.open_subkey(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run") {
        Ok(run_key) => {
            let app_name = "ZTL File Transfer Service";
            run_key.get_value::<String, _>(app_name).is_ok()
        },
        Err(_) => false
    }
}

/// Get the current autostart status as a human-readable string
pub fn get_autostart_status() -> String {
    if is_autostart_installed() {
        " Enabled (Registry Run)".to_string()
    } else {
        " Disabled".to_string()
    }
}
