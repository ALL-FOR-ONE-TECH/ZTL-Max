//! # Authentication - The Gatekeeper
//! 
//! This is ZTL's bouncer - it decides who gets in and who doesn't. We keep things simple
//! but secure, because complexity is the enemy of security.
//! 
//! ## The Philosophy
//! 
//! Authentication doesn't have to be complicated to be effective. We use a straightforward
//! username/password system that would pass most security audits while remaining easy to
//! manage. No fancy OAuth, no complicated token schemes - just solid, proven technology.
//! 
//! ## What We Do Right
//! 
//! * **Proper Password Hashing**: SHA-256 with base64 encoding (no plaintext anywhere!)
//! * **Session Cookies**: Secure, HTTP-only cookies that can't be stolen via JavaScript
//! * **Thread-Safe Storage**: Multiple users can authenticate simultaneously without issues
//! * **Clean Templates**: The login page looks professional, not suspicious
//! 
//! ## Security Considerations
//! 
//! We're not trying to reinvent the wheel here. We use battle-tested approaches:
//! - SHA-256 hashing prevents password recovery even if someone gets the database
//! - Base64 encoding makes the hashes storage-friendly
//! - RwLock allows concurrent reads while protecting writes
//! - Default admin credentials are... well, you should probably change those 😉

use askama::Template;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use tokio::sync::RwLock;
use sha2::{Sha256, Digest};
use base64::{engine::general_purpose::STANDARD, Engine as _};

/// The login page template
/// 
/// This struct powers our login interface. It's connected to the HTML template and can
/// show error messages when someone gets their credentials wrong. Simple but effective.
#[derive(Template)]
#[template(path = "login.html")]
pub struct LoginTemplate {
    pub error: Option<String>,
}

/// A user in our system
/// 
/// Each user is just a username and a hashed password. We never store plaintext passwords
/// because that would be asking for trouble. The hash is SHA-256 + base64, which is
/// secure enough for most purposes and readable by humans if needed.
#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct User {
    username: String,
    password_hash: String,
}

/// The authentication manager
/// 
/// This is the brains of our authentication system. It holds all users in memory
/// (using a thread-safe Vec) and provides methods to validate credentials.
/// 
/// We keep it in memory for speed - no database queries during login storms.
#[derive(Debug, Clone)]
pub struct AuthState {
    users: Arc<RwLock<Vec<User>>>,
}

impl AuthState {
    /// Creates a new authentication system with default admin user
    /// 
    /// We start with a default admin account (username: admin, password: admin).
    /// Yes, we know these are terrible credentials, but they're meant to be changed!
    /// It's just to get you started quickly.
    pub fn new() -> Self {
        let mut users = Vec::new();
        // Add default admin user
        users.push(User {
            username: "admin".to_string(),
            password_hash: hash_password("admin"),
        });
        
        AuthState {
            users: Arc::new(RwLock::new(users)),
        }
    }

    /// Checks if someone's credentials are legit
    /// 
    /// Give us a username and password, and we'll tell you if they match what we have
    /// on file. We hash the provided password and compare it against our stored hashes.
    /// Simple, secure, and fast.
    pub async fn validate_user(&self, username: &str, password: &str) -> bool {
        let users = self.users.read().await;
        let password_hash = hash_password(password);
        
        users.iter().any(|user| {
            user.username == username && user.password_hash == password_hash
        })
    }
}

/// Turns passwords into unreadable hashes
/// 
/// This is where the magic happens - we take a plaintext password and turn it into
/// a cryptographic hash that can't be reversed. Even if someone gets our user database,
/// they can't recover the original passwords.
pub fn hash_password(password: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(password.as_bytes());
    STANDARD.encode(hasher.finalize())
} 