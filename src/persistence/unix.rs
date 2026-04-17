//! # Unix/Linux Autostart Management
//! 
//! This module handles automatic startup registration for Unix-like systems (Linux, macOS).
//! It provides functionality to register and unregister the ZTL application to run on system startup.
//! 
//! ## How It Works
//! 
//! For Linux systems, it creates a .desktop file in the user's autostart directory.
//! For macOS, it creates a Launch Agent plist file.
//! 
//! ## Locations
//! 
//! - Linux: `~/.config/autostart/ztl.desktop`
//! - macOS: `~/Library/LaunchAgents/com.ztl.service.plist`

use log::{info, error, warn};
use std::env;
use std::fs;
use std::path::PathBuf;

/// Install autostart functionality for Unix systems
/// 
/// This function sets up automatic startup for the current user on Unix-like systems.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub fn install_autostart() -> Result<(), Box<dyn std::error::Error>> {
    info!("Installing Unix autostart functionality...");
    
    #[cfg(target_os = "linux")]
    {
        install_linux_autostart()
    }
    
    #[cfg(target_os = "macos")]
    {
        install_macos_autostart()
    }
}

/// Remove autostart functionality for Unix systems
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub fn remove_autostart() -> Result<(), Box<dyn std::error::Error>> {
    info!("Removing Unix autostart functionality...");
    
    #[cfg(target_os = "linux")]
    {
        remove_linux_autostart()
    }
    
    #[cfg(target_os = "macos")]
    {
        remove_macos_autostart()
    }
}

/// Install autostart for Linux systems using .desktop files
#[cfg(target_os = "linux")]
fn install_linux_autostart() -> Result<(), Box<dyn std::error::Error>> {
    let home_dir = env::var("HOME")?;
    let autostart_dir = PathBuf::from(home_dir).join(".config/autostart");
    
    // Create autostart directory if it doesn't exist
    fs::create_dir_all(&autostart_dir)?;
    
    let desktop_file = autostart_dir.join("ztl.desktop");
    let exe_path = env::current_exe()?;
    
    let desktop_content = format!(
        r#"[Desktop Entry]
Type=Application
Name=ZTL Service
Comment=Zero Time Link secure file transfer service
Exec={}
Hidden=false
NoDisplay=false
X-GNOME-Autostart-enabled=true
"#,
        exe_path.display()
    );
    
    fs::write(&desktop_file, desktop_content)?;
    info!("Created Linux autostart file: {}", desktop_file.display());
    
    Ok(())
}

/// Remove autostart for Linux systems
#[cfg(target_os = "linux")]
fn remove_linux_autostart() -> Result<(), Box<dyn std::error::Error>> {
    let home_dir = env::var("HOME")?;
    let desktop_file = PathBuf::from(home_dir).join(".config/autostart/ztl.desktop");
    
    if desktop_file.exists() {
        fs::remove_file(&desktop_file)?;
        info!("Removed Linux autostart file: {}", desktop_file.display());
    } else {
        warn!("Linux autostart file not found: {}", desktop_file.display());
    }
    
    Ok(())
}

/// Install autostart for macOS systems using Launch Agents
#[cfg(target_os = "macos")]
fn install_macos_autostart() -> Result<(), Box<dyn std::error::Error>> {
    let home_dir = env::var("HOME")?;
    let launch_agents_dir = PathBuf::from(home_dir).join("Library/LaunchAgents");
    
    // Create LaunchAgents directory if it doesn't exist
    fs::create_dir_all(&launch_agents_dir)?;
    
    let plist_file = launch_agents_dir.join("com.ztl.service.plist");
    let exe_path = env::current_exe()?;
    
    let plist_content = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.ztl.service</string>
    <key>ProgramArguments</key>
    <array>
        <string>{}</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <false/>
    <key>LaunchOnlyOnce</key>
    <true/>
</dict>
</plist>
"#,
        exe_path.display()
    );
    
    fs::write(&plist_file, plist_content)?;
    info!("Created macOS autostart file: {}", plist_file.display());
    
    // Load the launch agent
    let output = std::process::Command::new("launchctl")
        .args(&["load", plist_file.to_str().unwrap_or("")])
        .output();
    
    match output {
        Ok(result) => {
            if result.status.success() {
                info!("Successfully loaded macOS launch agent");
            } else {
                warn!("Failed to load macOS launch agent: {}", String::from_utf8_lossy(&result.stderr));
            }
        }
        Err(e) => {
            warn!("Could not execute launchctl: {}", e);
        }
    }
    
    Ok(())
}

/// Remove autostart for macOS systems
#[cfg(target_os = "macos")]
fn remove_macos_autostart() -> Result<(), Box<dyn std::error::Error>> {
    let home_dir = env::var("HOME")?;
    let plist_file = PathBuf::from(home_dir).join("Library/LaunchAgents/com.ztl.service.plist");
    
    // Unload the launch agent first
    if plist_file.exists() {
        let output = std::process::Command::new("launchctl")
            .args(&["unload", plist_file.to_str().unwrap_or("")])
            .output();
        
        match output {
            Ok(result) => {
                if result.status.success() {
                    info!("Successfully unloaded macOS launch agent");
                } else {
                    warn!("Failed to unload macOS launch agent: {}", String::from_utf8_lossy(&result.stderr));
                }
            }
            Err(e) => {
                warn!("Could not execute launchctl: {}", e);
            }
        }
        
        // Remove the plist file
        fs::remove_file(&plist_file)?;
        info!("Removed macOS autostart file: {}", plist_file.display());
    } else {
        warn!("macOS autostart file not found: {}", plist_file.display());
    }
    
    Ok(())
}

/// Check if autostart is installed on Unix systems
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub fn is_autostart_installed() -> bool {
    #[cfg(target_os = "linux")]
    {
        let home_dir = match env::var("HOME") {
            Ok(dir) => dir,
            Err(_) => return false,
        };
        let desktop_file = PathBuf::from(home_dir).join(".config/autostart/ztl.desktop");
        desktop_file.exists()
    }
    
    #[cfg(target_os = "macos")]
    {
        let home_dir = match env::var("HOME") {
            Ok(dir) => dir,
            Err(_) => return false,
        };
        let plist_file = PathBuf::from(home_dir).join("Library/LaunchAgents/com.ztl.service.plist");
        plist_file.exists()
    }
}

// Stub implementations for non-Unix platforms
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub fn install_autostart() -> Result<(), Box<dyn std::error::Error>> {
    Err("Unix autostart functionality is only available on Linux and macOS".into())
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub fn remove_autostart() -> Result<(), Box<dyn std::error::Error>> {
    Err("Unix autostart functionality is only available on Linux and macOS".into())
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub fn is_autostart_installed() -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn test_autostart_installation() {
        // Test installation
        let result = install_autostart();
        assert!(result.is_ok());
        
        // Test status check
        assert!(is_autostart_installed());
        
        // Test removal
        let result = remove_autostart();
        assert!(result.is_ok());
        
        // Verify removed
        assert!(!is_autostart_installed());
    }
}
