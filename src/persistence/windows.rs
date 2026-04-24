//! # Windows Autostart - Clean Persistence
//! 
//! This module implements AV-friendly persistence mechanisms for Windows systems.
//! Following security best practices, we only use methods that behave like normal
//! desktop software to avoid triggering antivirus quarantine.
//! 
//! ## Supported Persistence Methods
//! 
//! 1. **Registry Run Keys** - Standard user-level autostart
//! 2. **Startup Folder Shortcuts** - Windows shell integration
//! 
//! ## What We DON'T Use (AV-Friendly Approach)
//! 
//! - WMI Event Consumers (too suspicious)
//! - Windows Services (requires admin/signed installer)
//! - Task Scheduler with elevated privileges
//! - System-level persistence mechanisms
//! 
//! This approach ensures ZTL behaves like normal desktop software and avoids
//! detection by antivirus systems that flag suspicious persistence methods.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use crate::utils::hidden_cmd::hidden_cmd;
use log::{info, warn, error};
use winreg::enums::*;
use winreg::RegKey;

/// Represents the different persistence methods available
#[derive(Debug, Clone)]
pub enum PersistenceMethod {
    RegistryRun,
    StartupFolder,
}

/// Main autostart manager for Windows
pub struct AutostartManager {
    exe_path: PathBuf,
    app_name: String,
}

impl AutostartManager {
    /// Create a new autostart manager
    pub fn new() -> Result<Self, Box<dyn std::error::Error>> {
        let exe_path = env::current_exe()?;
        let app_name = "ZTL".to_string(); // Simple, non-suspicious name
        
        Ok(AutostartManager {
            exe_path,
            app_name,
        })
    }
    
    /// Install autostart using Registry Run key (primary method)
    pub fn install_registry_run(&self) -> Result<(), Box<dyn std::error::Error>> {
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let run_key = hkcu.open_subkey_with_flags("SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run", KEY_SET_VALUE)?;
        
        let exe_path_str = self.exe_path.to_string_lossy().to_string();
        run_key.set_value(&self.app_name, &exe_path_str)?;
        
        info!("Registry Run autostart installed successfully");
        Ok(())
    }
    
    /// Remove autostart from Registry Run key
    pub fn remove_registry_run(&self) -> Result<(), Box<dyn std::error::Error>> {
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let run_key = hkcu.open_subkey_with_flags("SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run", KEY_SET_VALUE)?;
        
        match run_key.delete_value(&self.app_name) {
            Ok(_) => {
                info!("Registry Run autostart removed successfully");
                Ok(())
            }
            Err(e) => {
                warn!("Failed to remove Registry Run autostart: {}", e);
                Err(Box::new(e))
            }
        }
    }
    
    /// Check if Registry Run autostart is installed
    pub fn is_registry_run_installed(&self) -> bool {
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        if let Ok(run_key) = hkcu.open_subkey("SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run") {
            if let Ok(value) = run_key.get_value::<String, _>(&self.app_name) {
                return value == self.exe_path.to_string_lossy();
            }
        }
        false
    }
    
    /// Install autostart using Startup folder shortcut (secondary method)
    pub fn install_startup_folder(&self) -> Result<(), Box<dyn std::error::Error>> {
        let startup_folder = self.get_startup_folder()?;
        let shortcut_path = startup_folder.join(format!("{}.lnk", self.app_name));
        
        // Create the shortcut using PowerShell (most reliable cross-Windows method)
        let ps_script = format!(
            r#"
            $WshShell = New-Object -comObject WScript.Shell
            $Shortcut = $WshShell.CreateShortcut("{}")
            $Shortcut.TargetPath = "{}"
            $Shortcut.WorkingDirectory = "{}"
            $Shortcut.Description = "ZTL Application"
            $Shortcut.Save()
            "#,
            shortcut_path.to_string_lossy(),
            self.exe_path.to_string_lossy(),
            self.exe_path.parent().unwrap_or(Path::new("")).to_string_lossy()
        );
        
        let output = hidden_cmd("powershell")
            .args(&["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", &ps_script])
            .output()?;
        
        if output.status.success() {
            info!("Startup folder shortcut created successfully");
            Ok(())
        } else {
            let error_msg = String::from_utf8_lossy(&output.stderr);
            error!("Failed to create startup folder shortcut: {}", error_msg);
            Err(format!("PowerShell error: {}", error_msg).into())
        }
    }
    
    /// Remove autostart from Startup folder
    pub fn remove_startup_folder(&self) -> Result<(), Box<dyn std::error::Error>> {
        let startup_folder = self.get_startup_folder()?;
        let shortcut_path = startup_folder.join(format!("{}.lnk", self.app_name));
        
        if shortcut_path.exists() {
            fs::remove_file(&shortcut_path)?;
            info!("Startup folder shortcut removed successfully");
        }
        
        Ok(())
    }
    
    /// Check if Startup folder autostart is installed
    pub fn is_startup_folder_installed(&self) -> bool {
        if let Ok(startup_folder) = self.get_startup_folder() {
            let shortcut_path = startup_folder.join(format!("{}.lnk", self.app_name));
            return shortcut_path.exists();
        }
        false
    }
    
    /// Get the Windows Startup folder path
    fn get_startup_folder(&self) -> Result<PathBuf, Box<dyn std::error::Error>> {
        // Use APPDATA environment variable to find startup folder
        let appdata = env::var("APPDATA")?;
        let startup_folder = PathBuf::from(appdata)
            .join("Microsoft")
            .join("Windows")
            .join("Start Menu")
            .join("Programs")
            .join("Startup");
        
        // Ensure the directory exists
        if !startup_folder.exists() {
            fs::create_dir_all(&startup_folder)?;
        }
        
        Ok(startup_folder)
    }
    
    /// Install both persistence methods (recommended)
    pub fn install_all(&self) -> Result<(), Box<dyn std::error::Error>> {
        let mut errors = Vec::new();
        
        // Try Registry Run first (primary method)
        if let Err(e) = self.install_registry_run() {
            errors.push(format!("Registry Run: {}", e));
        }
        
        // Try Startup folder as backup
        if let Err(e) = self.install_startup_folder() {
            errors.push(format!("Startup Folder: {}", e));
        }
        
        if errors.len() == 2 {
            return Err(format!("All persistence methods failed: {}", errors.join(", ")).into());
        }
        
        Ok(())
    }
    
    /// Remove all persistence methods
    pub fn remove_all(&self) -> Result<(), Box<dyn std::error::Error>> {
        let _ = self.remove_registry_run(); // Don't fail if one method fails
        let _ = self.remove_startup_folder();
        Ok(())
    }
    
    /// Check which persistence methods are currently active
    pub fn get_status(&self) -> PersistenceStatus {
        PersistenceStatus {
            registry_run: self.is_registry_run_installed(),
            startup_folder: self.is_startup_folder_installed(),
        }
    }
}

/// Status of persistence methods
#[derive(Debug)]
pub struct PersistenceStatus {
    pub registry_run: bool,
    pub startup_folder: bool,
}

impl PersistenceStatus {
    /// Check if any persistence method is active
    pub fn is_any_active(&self) -> bool {
        self.registry_run || self.startup_folder
    }
    
    /// Get a human-readable status string
    pub fn to_string(&self) -> String {
        let mut methods = Vec::new();
        
        if self.registry_run {
            methods.push("Registry Run");
        }
        
        if self.startup_folder {
            methods.push("Startup Folder");
        }
        
        if methods.is_empty() {
            "No persistence methods active".to_string()
        } else {
            format!("Active methods: {}", methods.join(", "))
        }
    }
}

/// Initialize autostart functionality (main entry point)
pub fn initialize_autostart() {
    match AutostartManager::new() {
        Ok(manager) => {
            // Try to install persistence methods
            if let Err(e) = manager.install_all() {
                warn!("Failed to install autostart: {}", e);
            } else {
                info!("Autostart persistence installed successfully");
            }
        }
        Err(e) => {
            error!("Failed to initialize autostart manager: {}", e);
        }
    }
}

/// Show current autostart status
pub fn show_autostart_status() {
    match AutostartManager::new() {
        Ok(manager) => {
            let status = manager.get_status();
            info!("Autostart Status: {}", status.to_string());
        }
        Err(e) => {
            error!("Failed to check autostart status: {}", e);
        }
    }
}

/// Remove all autostart persistence (cleanup function)
pub fn cleanup_autostart() {
    match AutostartManager::new() {
        Ok(manager) => {
            if let Err(e) = manager.remove_all() {
                warn!("Failed to cleanup autostart: {}", e);
            } else {
                info!("Autostart persistence cleaned up successfully");
            }
        }
        Err(e) => {
            error!("Failed to initialize autostart manager for cleanup: {}", e);
        }
    }
}
