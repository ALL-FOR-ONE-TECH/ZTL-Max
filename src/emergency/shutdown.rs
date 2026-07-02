//! # Emergency Controls
//!
//! Self-destruct and emergency shutdown capabilities for secure cleanup.
//! Provides web-based and bot-based kill switches with authentication.
//!
//! ## Security hardening (audit fixes)
//! - Token comparison is constant-time via `subtle::ConstantTimeEq` (no timing oracle)
//! - Endpoint locks out after 10 failed attempts
//! - 500 ms artificial delay on every failed attempt

use actix_web::{web, HttpResponse, HttpRequest};
use log::{info, warn};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;
use tokio::time::Duration;

/// Global shutdown signal
pub static EMERGENCY_SHUTDOWN: AtomicBool = AtomicBool::new(false);

/// Max failed attempts before the kill endpoint is locked out entirely.
const MAX_KILL_ATTEMPTS: u32 = 10;

/// Emergency control manager
pub struct EmergencyControls {
    auth_token: String,
    cleanup_enabled: bool,
    /// Counts consecutive failed authentication attempts.
    failed_attempts: AtomicU32,
}

impl EmergencyControls {
    pub fn new(auth_token: String) -> Self {
        Self {
            auth_token,
            cleanup_enabled: true,
            failed_attempts: AtomicU32::new(0),
        }
    }

    /// Verify authentication token using constant-time comparison.
    /// Locks out after MAX_KILL_ATTEMPTS consecutive failures.
    fn verify_auth(&self, provided_token: &str) -> bool {
        use subtle::ConstantTimeEq;
        // Lockout check
        if self.failed_attempts.load(Ordering::Relaxed) >= MAX_KILL_ATTEMPTS {
            warn!("[KILL] Endpoint locked — too many failed attempts");
            return false;
        }
        // Constant-time comparison — no timing oracle
        let ok: bool = self.auth_token.as_bytes()
            .ct_eq(provided_token.as_bytes())
            .into();
        if ok {
            self.failed_attempts.store(0, Ordering::Relaxed); // reset on success
        } else {
            self.failed_attempts.fetch_add(1, Ordering::Relaxed);
        }
        ok
    }
    
    /// Trigger emergency shutdown
    pub async fn trigger_shutdown(&self, remove_persistence: bool) -> Result<(), Box<dyn std::error::Error>> {
        info!(" Emergency shutdown initiated");
        
        // Set shutdown flag
        EMERGENCY_SHUTDOWN.store(true, Ordering::SeqCst);
        
        // Cleanup persistence if requested
        if remove_persistence && self.cleanup_enabled {
            self.cleanup_persistence().await?;
        }
        
        // Cleanup temporary files
        self.cleanup_temp_files().await?;
        
        // Self-delete the binary (Windows only)
        #[cfg(target_os = "windows")]
        {
            use crate::stealth::{delete_self, DeletionMethod, DeletionResult};
            info!(" Initiating self-deletion...");
            
            match delete_self(DeletionMethod::RenameAndDelete) {
                DeletionResult::Success => {
                    info!("    Self-deletion: SUCCESS - Binary will be deleted");
                }
                DeletionResult::Scheduled => {
                    info!("    Self-deletion: Scheduled for after process exit");
                }
                DeletionResult::Failed => {
                    warn!("    Self-deletion: Failed, trying CMD fallback...");
                    // Try delayed CMD method as fallback
                    let _ = delete_self(DeletionMethod::DelayedCmd);
                }
                DeletionResult::NotSupported => {
                    warn!("    Self-deletion: Not supported on this platform");
                }
            }
        }
        
        info!("Emergency shutdown complete");
        Ok(())
    }
    
    /// Remove all persistence mechanisms
    async fn cleanup_persistence(&self) -> Result<(), Box<dyn std::error::Error>> {
        info!("Removing persistence mechanisms...");
        
        #[cfg(target_os = "windows")]
        {
            use crate::persistence::windows::AutostartManager;
            if let Ok(manager) = AutostartManager::new() {
                let _ = manager.remove_all();
            }
        }
        
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            use crate::persistence::unix;
            let _ = unix::remove_autostart();
        }
        
        // Remove stealth persistence (Windows only)
        #[cfg(target_os = "windows")]
        {
            use crate::persistence::stealth_persistence::cleanup_stealth_persistence;
            let _ = cleanup_stealth_persistence();
        }
        
        info!("Persistence mechanisms removed");
        Ok(())
    }
    
    /// Cleanup temporary files and traces
    async fn cleanup_temp_files(&self) -> Result<(), Box<dyn std::error::Error>> {
        info!("Cleaning up temporary files...");

        // ── Gutmann-wipe the entire chats directory ───────────────────────
        use crate::security::gutmann_wipe::{secure_wipe_dir, WipeMethod};
        let chats = crate::messager::chats_dir();
        if chats.exists() {
            info!("Secure-wiping chats directory: {}", chats.display());
            match secure_wipe_dir(&chats, WipeMethod::DoD7Pass) {
                Ok(_)  => info!("Chats directory securely wiped"),
                Err(e) => warn!("Chats wipe partial (some files may remain): {}", e),
            }
        }

        // Remove .progress files
        if let Ok(entries) = std::fs::read_dir(".") {
            for entry in entries.flatten() {
                if let Ok(file_name) = entry.file_name().into_string() {
                    if file_name.ends_with(".progress") {
                        let _ = tokio::fs::remove_file(entry.path()).await;
                    }
                }
            }
        }
        
        info!("Cleanup complete");
        Ok(())
    }
}

/// Web handler for emergency kill switch
pub async fn emergency_kill_handler(
    req: HttpRequest,
    controls: web::Data<Arc<EmergencyControls>>,
) -> HttpResponse {
    // ── CSRF Origin check (FIX 5.2) ──
    let host = req.headers().get("host").and_then(|v| v.to_str().ok());
    if let (Some(host_val), Some(origin)) = (
        host,
        req.headers().get("origin").and_then(|v| v.to_str().ok()),
    ) {
        if let Ok(url) = url::Url::parse(origin) {
            let origin_host = url.host_str().unwrap_or("");
            let origin_port = url.port_or_known_default().map(|p| p.to_string()).unwrap_or_default();
            let expected = if origin_port.is_empty() {
                origin_host.to_string()
            } else {
                format!("{}:{}", origin_host, origin_port)
            };
            if host_val != expected {
                warn!("[CSRF] Blocked cross-origin kill POST from {:?}", origin);
                return HttpResponse::Forbidden().body("Cross-origin request denied");
            }
        }
    }

    // Check for authorization header
    let auth_token = match req.headers().get("X-Auth-Token") {
        Some(value) => match value.to_str() {
            Ok(token) => token,
            Err(_) => return HttpResponse::Unauthorized().body("Invalid auth token format"),
        },
        None => return HttpResponse::Unauthorized().body("Missing auth token"),
    };
    
    // Verify token (constant-time)
    if !controls.verify_auth(auth_token) {
        warn!("[KILL] Unauthorized shutdown attempt — bad token");
        // Artificial delay: makes brute-force timing impractical
        tokio::time::sleep(Duration::from_millis(500)).await;
        return HttpResponse::Unauthorized().body("Invalid credentials");
    }
    
    info!("Authorized emergency shutdown request received");
    
    // Trigger shutdown
    match controls.trigger_shutdown(true).await {
        Ok(_) => HttpResponse::Ok().body("Emergency shutdown initiated"),
        Err(e) => {
            warn!("Emergency shutdown failed: {}", e);
            HttpResponse::InternalServerError().body(format!("Shutdown failed: {}", e))
        }
    }
}

/// Generate a random auth token for emergency controls
pub fn generate_auth_token() -> String {
    use rand::Rng;
    const CHARSET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ\
                            abcdefghijklmnopqrstuvwxyz\
                            0123456789";
    const TOKEN_LEN: usize = 32;
    let mut rng = rand::thread_rng();
    
    (0..TOKEN_LEN)
        .map(|_| {
            let idx = rng.gen_range(0..CHARSET.len());
            CHARSET[idx] as char
        })
        .collect()
}

/// Check if emergency shutdown has been triggered
pub fn is_shutdown_triggered() -> bool {
    EMERGENCY_SHUTDOWN.load(Ordering::SeqCst)
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[test]
    fn test_auth_token_generation() {
        let token = generate_auth_token();
        assert_eq!(token.len(), 32);
        assert!(token.chars().all(|c| c.is_alphanumeric()));
    }
    
    #[test]
    fn test_verify_auth() {
        let controls = EmergencyControls::new("test123".to_string());
        assert!(controls.verify_auth("test123"));
        assert!(!controls.verify_auth("wrong"));
    }
}
