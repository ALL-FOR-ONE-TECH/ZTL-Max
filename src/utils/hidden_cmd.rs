//! Hidden Command Utility
//!
//! All process spawns on Windows MUST use these helpers to prevent
//! console windows from popping up. The CREATE_NO_WINDOW flag (0x08000000)
//! ensures child processes are completely invisible.

use std::process::Command;

/// Create a std::process::Command with CREATE_NO_WINDOW on Windows.
/// This prevents ANY console window from appearing when spawning processes.
pub fn hidden_cmd(program: &str) -> Command {
    let mut cmd = Command::new(program);
    
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x08000000); // CREATE_NO_WINDOW
    }
    
    cmd
}

/// Create a tokio::process::Command with CREATE_NO_WINDOW on Windows.
/// Async version for use with tokio runtime.
pub fn hidden_cmd_async(program: &str) -> tokio::process::Command {
    let mut cmd = tokio::process::Command::new(program);
    
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x08000000); // CREATE_NO_WINDOW
    }
    
    // Always pipe stdout/stderr to prevent console attachment
    cmd.stdout(std::process::Stdio::piped());
    cmd.stderr(std::process::Stdio::piped());
    
    cmd
}
