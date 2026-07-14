//! # Authentication — Argon2id + Server-Side Session Store
//!
//! ## What changed (vs the old implementation)
//!
//! | Old | New |
//! |-----|-----|
//! | SHA-256 (no salt) | Argon2id + random per-password salt |
//! | Cookie value = `"authenticated"` (forgeable) | Cookie = random 256-bit token, stored server-side |
//! | Default `admin / admin` | `ZTL_PASSWORD` env-var required at startup |
//! | Sync validate | Async, RwLock-guarded session map |
//!
//! ## Session lifecycle
//! 1. POST /login → `create_session()` → returns opaque hex token
//! 2. Cookie `ztl_session=<token>` set HttpOnly + SameSite=Strict
//! 3. Every protected route calls `is_session_valid(&req).await`
//! 4. Sessions expire after `SESSION_TTL` (12 hours)
//! 5. `purge_expired_sessions()` is called from a background task every hour

use askama::Template;
use serde::{Deserialize, Serialize};
use once_cell::sync::Lazy;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Instant, Duration};
use tokio::sync::RwLock;
use actix_web::HttpRequest;
use argon2::{
    password_hash::{rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2,
};

// ─── Constants ───────────────────────────────────────────────────────────────

/// Sessions expire after 12 hours of inactivity.
const SESSION_TTL: Duration = Duration::from_secs(12 * 3600);

// ─── Templates ───────────────────────────────────────────────────────────────

/// Login page template — shows optional error message.
#[derive(Template)]
#[template(path = "login.html")]
pub struct LoginTemplate {
    pub error: Option<String>,
}

// ─── Session Store ────────────────────────────────────────────────────────────

struct Session {
    created: Instant,
}

/// Global in-memory session store.
/// Key = random 256-bit hex token set in the cookie.
/// Value = session metadata (creation time).
static SESSION_STORE: Lazy<Arc<RwLock<HashMap<String, Session>>>> =
    Lazy::new(|| Arc::new(RwLock::new(HashMap::new())));

/// Generate a new session token and record it server-side.
/// Returns the opaque token to place in the `ztl_session` cookie.
pub async fn create_session() -> String {
    use rand::RngCore;
    let mut raw = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut raw);
    let token = hex::encode(raw);
    SESSION_STORE.write().await.insert(token.clone(), Session { created: Instant::now() });
    token
}

/// Check whether a request carries a valid, non-expired session cookie.
pub async fn is_session_valid(req: &HttpRequest) -> bool {
    let token = match req.cookie("ztl_session") {
        Some(c) => c.value().to_string(),
        None    => return false,
    };
    let store = SESSION_STORE.read().await;
    match store.get(&token) {
        Some(s) => s.created.elapsed() < SESSION_TTL,
        None    => false,
    }
}

/// Invalidate a session token (for explicit logout).
pub async fn invalidate_session(token: &str) {
    SESSION_STORE.write().await.remove(token);
}

/// Remove all expired sessions. Call this from a background task (e.g., hourly).
pub async fn purge_expired_sessions() {
    SESSION_STORE.write().await.retain(|_, s| s.created.elapsed() < SESSION_TTL);
}

// ─── User Store ───────────────────────────────────────────────────────────────

/// A stored user record.
#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct User {
    pub username: String,
    /// Argon2id PHC string — includes the random salt and algorithm parameters.
    pub password_hash: String,
}

/// Thread-safe, in-memory user registry.
#[derive(Debug, Clone)]
pub struct AuthState {
    users: Arc<RwLock<Vec<User>>>,
}

impl AuthState {
    /// Initialise from the `ZTL_PASSWORD` environment variable.
    ///
    /// # Panics
    /// Panics immediately at startup if:
    ///   - `ZTL_PASSWORD` is not set (no silent fallback — operator must configure)
    ///   - Password is shorter than 16 characters
    ///   - Password matches a known weak/default value
    pub fn new() -> Self {
        // ── Hard requirement: ZTL_PASSWORD must be explicitly set ──────────────
        let password = std::env::var("ZTL_PASSWORD")
            .unwrap_or_else(|_| {
                eprintln!(
                    "\n[AUTH] FATAL: ZTL_PASSWORD environment variable is not set.\n\
                     This server requires an explicit strong password.\n\
                     Set it before starting:\n\
                     \n\
                       Windows:  $env:ZTL_PASSWORD = (New-Guid).ToString() + (New-Guid).ToString()\n\
                       Linux:    export ZTL_PASSWORD=\"$(openssl rand -base64 48)\"\n\
                     \n\
                     No default password exists. This is intentional.\n"
                );
                std::process::exit(1);
            });

        // ── Minimum length ────────────────────────────────────────────────────
        if password.len() < 16 {
            eprintln!(
                "\n[AUTH] FATAL: ZTL_PASSWORD must be at least 16 characters long.\n\
                 Current length: {} characters.\n",
                password.len()
            );
            std::process::exit(1);
        }

        // ── Block known default / trivially-weak passwords ────────────────────
        const BLOCKED: &[&str] = &[
            "changeme", "changeme!", "password", "admin", "ztl", "ztladmin",
            "123456", "qwerty", "letmein", "ZTL_PASSWORD", "default",
        ];
        let pw_lower = password.to_lowercase();
        if BLOCKED.iter().any(|b| pw_lower == b.to_lowercase()) {
            eprintln!(
                "\n[AUTH] FATAL: ZTL_PASSWORD is a known default/weak value and has been rejected.\n\
                 Choose a strong, unique password.\n"
            );
            std::process::exit(1);
        }

        let hash = hash_password_argon2(&password)
            .expect("[AUTH] Failed to hash ZTL_PASSWORD via Argon2id");

        log::info!("[AUTH] Password configured. Length: {} chars.", password.len());

        AuthState {
            users: Arc::new(RwLock::new(vec![
                User { username: "admin".to_string(), password_hash: hash }
            ])),
        }
    }


    /// Validate username + password. Returns `true` only on exact match.
    pub async fn validate_user(&self, username: &str, password: &str) -> bool {
        let users = self.users.read().await;
        for user in users.iter() {
            if user.username == username {
                return verify_password_argon2(password, &user.password_hash);
            }
        }
        false
    }
}

// ─── Argon2id Helpers ─────────────────────────────────────────────────────────

/// Hash a password with Argon2id + a cryptographically random salt.
/// Returns an Argon2 PHC string (e.g. `$argon2id$v=19$m=19456,...`).
pub fn hash_password_argon2(password: &str) -> Result<String, argon2::password_hash::Error> {
    let salt   = SaltString::generate(&mut OsRng);
    let argon2 = Argon2::default(); // Argon2id, m=19456, t=2, p=1
    Ok(argon2.hash_password(password.as_bytes(), &salt)?.to_string())
}

/// Verify a plaintext password against a stored Argon2id PHC hash string.
pub fn verify_password_argon2(password: &str, phc_hash: &str) -> bool {
    let parsed = match PasswordHash::new(phc_hash) {
        Ok(h)  => h,
        Err(_) => return false,
    };
    Argon2::default().verify_password(password.as_bytes(), &parsed).is_ok()
}

/// Legacy shim — kept for call sites in duress.rs that still use the old name.
/// Routes through Argon2id; the result is a PHC string, not a bare hash.
#[allow(dead_code)]
pub fn hash_password(password: &str) -> String {
    hash_password_argon2(password).unwrap_or_default()
}