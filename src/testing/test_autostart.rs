//! Test module for autostart functionality
//! 
//! This module provides simple tests to verify that our AV-friendly
//! persistence mechanisms work correctly.

#[cfg(all(test, target_os = "windows"))]
mod tests {
    use crate::persistence::windows::*;
    
    #[test]
    fn test_autostart_manager_creation() {
        let manager = AutostartManager::new();
        assert!(manager.is_ok(), "AutostartManager should be created successfully");
    }
    
    #[test]
    fn test_persistence_status() {
        if let Ok(manager) = AutostartManager::new() {
            let status = manager.get_status();
            // Just verify we can get status without panicking
            println!("Persistence status: {}", status.to_string());
        }
    }
}

/// Manual test function for autostart functionality (Windows only)
/// Call this to test persistence installation/removal
#[cfg(target_os = "windows")]
pub fn test_autostart_functionality() {
    use crate::persistence::windows::AutostartManager;
    
    println!("Testing ZTL Autostart Functionality");
    println!("===================================");
    
    match AutostartManager::new() {
        Ok(manager) => {
            // Show initial status
            let initial_status = manager.get_status();
            println!("Initial status: {}", initial_status.to_string());
            
            // Test installation
            println!("\nTesting installation...");
            match manager.install_all() {
                Ok(_) => {
                    println!("✓ Installation successful");
                    
                    // Check status after installation
                    let post_install_status = manager.get_status();
                    println!("Post-install status: {}", post_install_status.to_string());
                    
                    // Test removal
                    println!("\nTesting removal...");
                    match manager.remove_all() {
                        Ok(_) => {
                            println!("✓ Removal successful");
                            
                            // Check final status
                            let final_status = manager.get_status();
                            println!("Final status: {}", final_status.to_string());
                        }
                        Err(e) => println!("✗ Removal failed: {}", e),
                    }
                }
                Err(e) => println!("✗ Installation failed: {}", e),
            }
        }
        Err(e) => {
            println!("✗ Failed to create AutostartManager: {}", e);
        }
    }
}

/// Stub function for non-Windows platforms
#[cfg(not(target_os = "windows"))]
pub fn test_autostart_functionality() {
    println!("Autostart testing is only available on Windows");
}
