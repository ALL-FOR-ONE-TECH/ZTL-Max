//! # Duress & Coercion System
//!
//! Provides a "duress password" that appears to log in normally but secretly:
//! 1. Serves a fake, innocuous-looking session (decoy conversations)
//! 2. Silently Gutmann-wipes all real chat data and keys in the background
//! 3. Schedules binary self-deletion after a grace period
//!
//! ## How to Use
//!
//! Set the duress password via environment variable at startup:
//! ```
//! DURESS_PASSWORD=somepassword ZTL_PASSWORD=realpassword ./ztl
//! ```
//!
//! Or configure programmatically via `DuressConfig`.
//!
//! When the duress password is entered at `/login`, the response looks identical
//! to a real login — same redirect, same session cookie. The real data wipe
//! runs in a background Tokio task, completing within seconds.

use std::sync::Arc;
use tokio::sync::{Mutex, RwLock};
use log::{info, warn};
use crate::security::gutmann_wipe::{secure_wipe_dir, secure_wipe_file, WipeMethod};
use crate::messager::chats_dir;

// ─── Types ────────────────────────────────────────────────────────────────────

/// Result of a login attempt.
#[derive(Debug, PartialEq, Eq)]
pub enum LoginResult {
    /// Real credentials — proceed normally.
    Authenticated,
    /// Duress credentials — start silent wipe, return fake session.
    DuressTriggered,
    /// Wrong credentials.
    Failed,
}

/// Global duress state — tracks whether a wipe is already in progress.
pub struct DuressState {
    /// SHA-256 hash of the real password (base64-encoded).
    real_hash:   RwLock<String>,
    /// SHA-256 hash of the duress password.
    duress_hash: RwLock<String>,
    /// True once a duress wipe has been kicked off.
    wiping:      Mutex<bool>,
}

impl DuressState {
    /// Initialise with hashed credentials. Reads env vars if set:
    /// `ZTL_PASSWORD` (real) and `DURESS_PASSWORD`.
    pub fn new() -> Self {
        let real_password   = std::env::var("ZTL_PASSWORD").unwrap_or_else(|_| "admin".to_string());
        let duress_password = std::env::var("DURESS_PASSWORD").unwrap_or_default();

        Self {
            real_hash:   RwLock::new(hash_password(&real_password)),
            duress_hash: RwLock::new(hash_password(&duress_password)),
            wiping:      Mutex::new(false),
        }
    }

    /// Check a submitted password and return the appropriate `LoginResult`.
    pub async fn check_password(&self, submitted: &str) -> LoginResult {
        let submitted_hash = hash_password(submitted);

        let real   = self.real_hash.read().await.clone();
        let duress = self.duress_hash.read().await.clone();

        // Duress has a non-empty hash AND duress password is configured
        if !duress.is_empty() && submitted_hash == duress {
            return LoginResult::DuressTriggered;
        }
        if submitted_hash == real {
            return LoginResult::Authenticated;
        }
        LoginResult::Failed
    }

    /// Trigger the background data wipe. Idempotent — safe to call multiple times.
    pub async fn trigger_wipe(self: Arc<Self>) {
        {
            let mut wiping = self.wiping.lock().await;
            if *wiping {
                warn!("[DURESS] Wipe already in progress — ignoring duplicate trigger");
                return;
            }
            *wiping = true;
        }

        // Phase 1: Write a "wipe pending" marker immediately (survives crashes)
        let marker_path = {
            let mut p = chats_dir();
            p.push(".wipe_pending");
            p
        };
        let _ = std::fs::write(&marker_path, b"1");

        tokio::spawn(async move {
            info!("[DURESS] ⚠️  Duress password entered — starting silent data destruction");

            // 1. Wipe all chat files
            let dir = chats_dir();
            if dir.exists() {
                match secure_wipe_dir(&dir, WipeMethod::DoD7Pass) {
                    Ok(_)  => info!("[DURESS] Chat directory wiped"),
                    Err(e) => warn!("[DURESS] Chat dir wipe partial: {}", e),
                }
            }

            // 2. Wipe the server key file specifically (it may already be gone with dir)
            let mut key_file = chats_dir();
            key_file.push(".zlt_server_key");
            if key_file.exists() {
                let _ = secure_wipe_file(&key_file, WipeMethod::DoD7Pass);
            }

            // Phase 3: Schedule binary self-deletion after short grace period
            //    (keeps fake session alive just long enough to send the HTTP response)
            #[cfg(target_os = "windows")]
            {
                let grace = std::time::Duration::from_secs(5); // minimal grace (Fix 2.3)
                tokio::time::sleep(grace).await;
                use crate::stealth::{delete_self, DeletionMethod};
                let _ = delete_self(DeletionMethod::DelayedCmd);
                info!("[DURESS] Self-deletion scheduled");
            }

            // Phase 4: Remove pending marker — wipe is complete
            let _ = std::fs::remove_file(&marker_path);
            info!("[DURESS] Destruction sequence complete");
        });
    }
}

// ─── Global Singleton ─────────────────────────────────────────────────────────

use once_cell::sync::Lazy;
pub static DURESS: Lazy<Arc<DuressState>> = Lazy::new(|| Arc::new(DuressState::new()));

/// Convenience wrapper used by `main.rs` login handler.
pub async fn evaluate_login(username: &str, password: &str) -> LoginResult {
    // Username is always "admin" in current ZTL — keep that contract
    if username != "admin" {
        return LoginResult::Failed;
    }
    DURESS.check_password(password).await
}

/// Called by the login handler when `DuressTriggered` is returned.
/// Kicks off background wipe and returns immediately so the HTTP response
/// can be sent without delay (attacker must not notice the extra latency).
pub fn start_silent_wipe() {
    let state = Arc::clone(&DURESS);
    tokio::spawn(async move {
        state.trigger_wipe().await;
    });
}

/// Check for and complete any pending wipe from a previous interrupted session.
/// Call this before `init_messenger()` in main.rs startup.
pub fn check_and_complete_pending_wipe() {
    let mut marker = chats_dir();
    marker.push(".wipe_pending");
    if marker.exists() {
        log::warn!("[DURESS] Pending wipe marker found — completing interrupted wipe");
        // Small grace so the operator can see why the app feels "off" after restart
        std::thread::sleep(std::time::Duration::from_secs(3));
        let dir = chats_dir();
        let _ = crate::security::gutmann_wipe::secure_wipe_dir(&dir, WipeMethod::DoD7Pass);
    }
}

// ─── Fake Conversation Data ───────────────────────────────────────────────────

/// Returns benign-looking HTML for a fake "inbox" that the duress session shows.
/// Looks like a real ZTL inbox with mundane conversations.
pub fn fake_inbox_json() -> &'static str {
    r#"[
        {"id":"a1b2c3","title":"IT Support","conv_type":"1to1","modified_ms":1719400000000,"size_bytes":1024,"has_active_invites":false},
        {"id":"d4e5f6","title":"Project Meeting Notes","conv_type":"1to1","modified_ms":1719300000000,"size_bytes":2048,"has_active_invites":false},
        {"id":"g7h8i9","title":"Lunch Plans","conv_type":"1to1","modified_ms":1719200000000,"size_bytes":512,"has_active_invites":false}
    ]"#
}

// ─── Helpers ─────────────────────────────────────────────────────────────────

/// Hash a password with BLAKE3 using a fixed domain-derived key.
///
/// Using domain separation ("ztl duress hash v1") means:
/// 1. Rainbow tables built for plain SHA-256 don't apply.
/// 2. Hashes from this context can't be cross-checked against other contexts.
/// 3. An empty password returns an empty string (duress disabled).
fn hash_password(password: &str) -> String {
    if password.is_empty() { return String::new(); }
    // Derive a 32-byte BLAKE3 key from the domain tag
    let key = blake3::derive_key("ztl duress hash v1", b"ztl-internal");
    let hash = blake3::keyed_hash(&key, password.as_bytes());
    hex::encode(hash.as_bytes())
}

// ─── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn correct_password_authenticates() {
        std::env::set_var("ZTL_PASSWORD", "realpass123");
        std::env::remove_var("DURESS_PASSWORD");
        let state = DuressState::new();
        assert_eq!(state.check_password("realpass123").await, LoginResult::Authenticated);
    }

    #[tokio::test]
    async fn wrong_password_fails() {
        std::env::set_var("ZTL_PASSWORD", "realpass123");
        let state = DuressState::new();
        assert_eq!(state.check_password("wrongpass").await, LoginResult::Failed);
    }

    #[tokio::test]
    async fn duress_password_triggers_duress() {
        std::env::set_var("ZTL_PASSWORD",   "realpass123");
        std::env::set_var("DURESS_PASSWORD", "duresspass");
        let state = DuressState::new();
        assert_eq!(state.check_password("duresspass").await, LoginResult::DuressTriggered);
    }

    #[tokio::test]
    async fn no_duress_configured_means_duress_never_triggers() {
        std::env::set_var("ZTL_PASSWORD", "realpass123");
        std::env::set_var("DURESS_PASSWORD", ""); // empty = disabled
        let state = DuressState::new();
        assert_ne!(state.check_password("realpass123").await, LoginResult::DuressTriggered);
    }
}
