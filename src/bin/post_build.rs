//! Post-build tool to create stealth-named binary copies
//! Run this after: cargo build --release
//! 
//! Usage: cargo run --bin post_build --release

use std::env;
use std::fs;
use std::path::PathBuf;
use std::io;

fn main() -> io::Result<()> {
    println!("🔨 Creating stealth-named binaries...\n");
    
    // Find the workspace root
    let manifest_dir = env::var("CARGO_MANIFEST_DIR")
        .unwrap_or_else(|_| ".".to_string());
    let workspace_root = PathBuf::from(manifest_dir);
    
    // Locate the release directory
    let target_dir = workspace_root.join("target").join("release");
    
    if !target_dir.exists() {
        eprintln!("❌ Error: target/release directory not found");
        eprintln!("   Please run 'cargo build --release' first");
        return Ok(());
    }
    
    // Determine source binary name
    #[cfg(target_os = "windows")]
    let binary_name = "ztl.exe";
    
    #[cfg(not(target_os = "windows"))]
    let binary_name = "ztl";
    
    let source_binary = target_dir.join(binary_name);
    
    if !source_binary.exists() {
        eprintln!("❌ Error: {} not found in target/release/", binary_name);
        eprintln!("   Please run 'cargo build --release' first");
        return Ok(());
    }
    
    // Get file size
    let file_size = fs::metadata(&source_binary)?.len();
    println!("📦 Source binary: {} ({} bytes)\n", binary_name, file_size);
    
    // Create stealth copies
    let stealth_names = get_stealth_names();
    let mut success_count = 0;
    
    for name in &stealth_names {
        let dest = target_dir.join(name);
        match fs::copy(&source_binary, &dest) {
            Ok(_) => {
                println!("  ✓ Created: {}", name);
                success_count += 1;
            }
            Err(e) => {
                eprintln!("  ✗ Failed to create {}: {}", name, e);
            }
        }
    }
    
    println!("\n✅ Created {} stealth-named binaries", success_count);
    println!("📁 Location: {}", target_dir.display());
    println!("\n💡 You can now run any of these:");
    for name in &stealth_names {
        println!("   ./{}", name);
    }
    
    Ok(())
}

#[cfg(target_os = "windows")]
fn get_stealth_names() -> Vec<String> {
    vec![
        "system_service.exe".to_string(),
        "WindowsUpdate.exe".to_string(),
        "chrome_updater.exe".to_string(),
        "svchost_update.exe".to_string(),
        "MicrosoftEdgeUpdate.exe".to_string(),
    ]
}

#[cfg(target_os = "linux")]
fn get_stealth_names() -> Vec<String> {
    vec![
        "system_service".to_string(),
        "update_helper".to_string(),
        "gvfs-metadata".to_string(),
        "dbus-daemon".to_string(),
        "systemd-update".to_string(),
    ]
}

#[cfg(target_os = "macos")]
fn get_stealth_names() -> Vec<String> {
    vec![
        "system_service".to_string(),
        "update_helper".to_string(),
        "mdwrite".to_string(),
        "metadata_helper".to_string(),
        "com.apple.update".to_string(),
    ]
}

#[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
fn get_stealth_names() -> Vec<String> {
    vec![
        "system_service".to_string(),
        "update_helper".to_string(),
    ]
}
