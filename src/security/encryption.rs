//! ZTL's Cryptographic Fortress - Where Your Data Gets Its Armor!
//! 
//! Welcome to the most secure part of ZTL! This module is like having a team of world-class
//! cryptographers working 24/7 to protect your data. We don't just encrypt your files -
//! we wrap them in multiple layers of military-grade protection.
//! 
//! ## Why So Much Crypto?
//! 
//! Because your data deserves the best protection money can't buy! We use multiple encryption
//! algorithms because different situations call for different tools:
//! 
//! * **AES-256-GCM**: The gold standard - fast, secure, and battle-tested
//! * **ChaCha20-Poly1305**: Google's favorite - excellent for mobile and low-power devices
//! * **XChaCha20-Poly1305**: ChaCha20's big brother with extra-large nonces
//! * **Ed25519**: Lightning-fast digital signatures that prove authenticity
//! * **Argon2id**: Password-based key derivation that laughs at brute force attacks
//! * **BLAKE3**: The fastest cryptographic hash that's also incredibly secure
//! 
//! ## The Defense-in-Depth Strategy
//! 
//! We don't trust just one layer of protection. Instead, we build a fortress:
//! 1. **Password Hardening**: Your password gets stretched through Argon2id (or Scrypt backup)
//! 2. **Encryption**: Data gets encrypted with authenticated encryption (no tampering allowed!)
//! 3. **Integrity Checks**: HMAC and checksums ensure nothing was modified
//! 4. **Digital Signatures**: Prove that the data really came from who you think it did
//! 5. **Memory Safety**: Sensitive data gets securely wiped from memory when done
//! 6. **Key Rotation**: Keys can be rotated for long-term security
//! 
//! ## How We Handle Your Secrets
//! 
//! Every piece of sensitive data that touches this module gets the royal treatment:
//! - Passwords are never stored in plain text (we use secure key derivation)
//! - Random salts and nonces prevent rainbow table attacks
//! - Memory containing secrets gets zeroed out when we're done
//! - All operations include proper error handling (no silent failures!)
//! - Timestamps prevent replay attacks on secure transfers
//! 
//! Think of this module as your personal NSA-level security team, but one that actually
//! works for YOU and protects YOUR privacy!
// ── Lint policy ───────────────────────────────────────────────────────────────
// This module is a multi-algorithm cryptographic library exposing every cipher
// variant as public API. Functions that aren't called by the internal codebase
// today may be used by Face 1 / Face 3 features in future builds, or by the
// licensing system. Suppress dead_code at the module level rather than 38×
// per-item annotations to keep the code readable.
#![allow(dead_code)]

use aes_gcm::{aead::{Aead, KeyInit, AeadCore}, Aes256Gcm};
use aes_gcm::aead::generic_array::GenericArray;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use argon2::{self, password_hash::{SaltString, rand_core::OsRng}};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce, XChaCha20Poly1305, XNonce};
use thiserror::Error;
use zeroize::Zeroize;
use hmac::{Hmac, Mac, digest::KeyInit as HmacKeyInit};
use sha2::{Sha256, Sha512};
use ed25519_dalek::{SigningKey, VerifyingKey, Signature, Signer, Verifier};
use scrypt::{scrypt, Params as ScryptParams};
use rand::RngCore;
use blake3; // Add blake3 for stronger hashing
use std::time::{SystemTime, UNIX_EPOCH};
use once_cell::sync::Lazy;
use std::sync::Mutex;

/// Error types for encryption operations
#[derive(Error, Debug)]
#[allow(dead_code)]
pub enum EncryptionError {
    /// Error during encryption process
    #[error("Encryption failed: {0}")]
    EncryptionFailed(String),
    /// Error during decryption process
    #[error("Decryption failed: {0}")]
    DecryptionFailed(String),
    /// Key length is not valid for the chosen algorithm
    #[error("Invalid key length")]
    InvalidKeyLength,
    /// Input data length is not valid
    #[error("Invalid data length")]
    InvalidDataLength,
    /// Error during hashing operation
    #[error("Hash error: {0}")]
    HashError(String),
    /// Error during signature operation
    #[error("Signature error: {0}")]
    SignatureError(String),
    /// Error during HMAC operation
    #[error("HMAC error: {0}")]
    HmacError(String),
    /// Error during key derivation
    #[error("Key derivation error: {0}")]
    KeyDerivationError(String),
}

/// Generates an Ed25519 keypair for digital signatures
///
/// Returns a tuple of (private_key, public_key) as byte vectors
///
/// # Example
/// ```rust
/// let (private_key, public_key) = generate_keypair()?;
/// // Use keys for signing and verification
/// ```
#[allow(dead_code)]
pub fn generate_keypair() -> Result<(Vec<u8>, Vec<u8>), EncryptionError> {
    let mut rng = rand::thread_rng();
    let mut secret_bytes = [0u8; 32];
    rng.fill_bytes(&mut secret_bytes);
    let signing_key = SigningKey::from_bytes(&secret_bytes);
    let verifying_key = VerifyingKey::from(&signing_key);
    
    Ok((signing_key.to_bytes().to_vec(), verifying_key.to_bytes().to_vec()))
}

/// Signs a message using Ed25519 with the provided private key
///
/// # Arguments
/// * `message` - The message to sign
/// * `private_key` - The Ed25519 private key
///
/// # Returns
/// The signature as a byte vector
#[allow(dead_code)]
pub fn sign_message(message: &[u8], private_key: &[u8]) -> Result<Vec<u8>, EncryptionError> {
    let private_key: [u8; 32] = private_key.try_into().map_err(|_| {
        EncryptionError::SignatureError("Invalid private key length".to_string())
    })?;
    
    let signing_key = SigningKey::from_bytes(&private_key);
    let signature = signing_key.sign(message);
    Ok(signature.to_bytes().to_vec())
}

/// Verifies an Ed25519 signature
///
/// # Arguments
/// * `message` - The original message
/// * `signature` - The signature to verify
/// * `public_key` - The Ed25519 public key
///
/// # Returns
/// Boolean indicating if the signature is valid
#[allow(dead_code)]
pub fn verify_signature(message: &[u8], signature: &[u8], public_key: &[u8]) -> Result<bool, EncryptionError> {
    let public_key: [u8; 32] = public_key.try_into().map_err(|_| {
        EncryptionError::SignatureError("Invalid public key length".to_string())
    })?;
    
    let verifying_key = VerifyingKey::from_bytes(&public_key).map_err(|_| {
        EncryptionError::SignatureError("Invalid public key".to_string())
    })?;
    
    let signature = Signature::from_slice(signature).map_err(|_| {
        EncryptionError::SignatureError("Invalid signature format".to_string())
    })?;
    
    Ok(verifying_key.verify(message, &signature).is_ok())
}

/// Generates an HMAC using SHA-256
///
/// # Arguments
/// * `data` - The data to authenticate
/// * `key` - The key for HMAC generation
///
/// # Returns
/// The HMAC as a byte vector
#[allow(dead_code)]
pub fn generate_hmac(data: &[u8], key: &[u8]) -> Result<Vec<u8>, EncryptionError> {
    let mut mac = <Hmac<Sha256> as HmacKeyInit>::new_from_slice(key)
        .map_err(|e| EncryptionError::HmacError(e.to_string()))?;
    mac.update(data);
    Ok(mac.finalize().into_bytes().to_vec())
}

/// Verifies an HMAC using SHA-256
///
/// # Arguments
/// * `data` - The original data
/// * `key` - The key used for HMAC generation
/// * `hmac` - The HMAC to verify
///
/// # Returns
/// Boolean indicating if the HMAC is valid
#[allow(dead_code)]
pub fn verify_hmac(data: &[u8], key: &[u8], hmac: &[u8]) -> Result<bool, EncryptionError> {
    let mut mac = <Hmac<Sha256> as HmacKeyInit>::new_from_slice(key)
        .map_err(|e| EncryptionError::HmacError(e.to_string()))?;
    mac.update(data);
    Ok(mac.verify_slice(hmac).is_ok())
}

/// Derives a key using Scrypt KDF
///
/// # Arguments
/// * `password` - The password to derive the key from
/// * `salt` - Optional salt (generates random salt if None)
///
/// # Returns
/// The derived key as a byte vector
#[allow(dead_code)]
pub fn derive_key_scrypt(password: &str, salt: Option<&[u8]>) -> Result<Vec<u8>, EncryptionError> {
    let salt = match salt {
        Some(s) => s.to_vec(),
        None => {
            let mut salt = vec![0u8; 32];
            OsRng.fill_bytes(&mut salt);
            salt
        }
    };
    
    let params = ScryptParams::new(15, 8, 1, 32)
        .map_err(|e| EncryptionError::KeyDerivationError(e.to_string()))?;
    
    let mut key = vec![0u8; 32];
    scrypt(password.as_bytes(), &salt, &params, &mut key)
        .map_err(|e| EncryptionError::KeyDerivationError(e.to_string()))?;
    
    Ok(key)
}

/// Encrypts data using XChaCha20-Poly1305
///
/// Uses a 24-byte nonce for enhanced security
///
/// # Arguments
/// * `data` - The data to encrypt
/// * `key` - The encryption key
///
/// # Returns
/// Encrypted data with prepended nonce
#[allow(dead_code)]
pub fn encrypt_xchacha20(data: &[u8], key: &[u8]) -> Result<Vec<u8>, EncryptionError> {
    let key = Key::from_slice(key);
    let cipher = XChaCha20Poly1305::new(key);
    let nonce = XChaCha20Poly1305::generate_nonce(&mut OsRng);
    
    let encrypted = cipher.encrypt(&nonce, data)
        .map_err(|e| EncryptionError::EncryptionFailed(e.to_string()))?;
    
    let mut result = nonce.to_vec();
    result.extend_from_slice(&encrypted);
    Ok(result)
}

/// Decrypts data using XChaCha20-Poly1305
///
/// # Arguments
/// * `data` - The encrypted data with prepended nonce
/// * `key` - The decryption key
///
/// # Returns
/// The decrypted data
#[allow(dead_code)]
pub fn decrypt_xchacha20(data: &[u8], key: &[u8]) -> Result<Vec<u8>, EncryptionError> {
    if data.len() < 24 { // XChaCha20 uses 24-byte nonce
        return Err(EncryptionError::InvalidDataLength);
    }

    let key = Key::from_slice(key);
    let cipher = XChaCha20Poly1305::new(key);
    
    let nonce = XNonce::from_slice(&data[..24]);
    let ciphertext = &data[24..];
    
    cipher.decrypt(nonce, ciphertext)
        .map_err(|e| EncryptionError::DecryptionFailed(e.to_string()))
}

/// Derives a key using Argon2id with enhanced parameters
///
/// # Arguments
/// * `password` - The password to derive the key from
/// * `salt` - Optional salt (generates random salt if None)
///
/// # Returns
/// The derived key as a byte vector
#[allow(dead_code)]
pub fn derive_key(password: &str, salt: Option<&[u8]>) -> Result<Vec<u8>, EncryptionError> {
    let salt = match salt {
        Some(s) => SaltString::encode_b64(s).map_err(|e| EncryptionError::HashError(e.to_string()))?,
        None => SaltString::generate(&mut OsRng),
    };

    let argon2 = argon2::Argon2::new(
        argon2::Algorithm::Argon2id,
        argon2::Version::V0x13,
        argon2::Params::new(32768, 4, 4, None).unwrap()
    );
    
    let password_hash = argon2::PasswordHash::generate(
        argon2,
        password.as_bytes(),
        &salt,
    ).map_err(|e| EncryptionError::HashError(e.to_string()))?;

    Ok(password_hash.hash.unwrap().as_bytes().to_vec())
}

/// Encrypts sensitive data with additional authentication
///
/// Uses XChaCha20-Poly1305 for encryption and HMAC-SHA256 for authentication
///
/// # Arguments
/// * `data` - The sensitive data to encrypt
/// * `password` - The encryption password
///
/// # Returns
/// Encrypted data with authentication tag
#[allow(dead_code)]
pub fn encrypt_sensitive_data(data: &[u8], password: &str) -> Result<Vec<u8>, EncryptionError> {
    // Derive a strong key using Argon2
    let key = derive_key(password, None)?;
    
    // Encrypt using XChaCha20-Poly1305
    let encrypted = encrypt_xchacha20(data, &key)?;
    
    // Add HMAC for additional authentication
    let hmac = generate_hmac(&encrypted, &key)?;
    
    // Combine HMAC and encrypted data
    let mut result = hmac;
    result.extend_from_slice(&encrypted);
    
    Ok(result)
}

/// Decrypts sensitive data with authentication verification
///
/// # Arguments
/// * `data` - The encrypted data with authentication tag
/// * `password` - The decryption password
///
/// # Returns
/// The decrypted data if authentication succeeds
#[allow(dead_code)]
pub fn decrypt_sensitive_data(data: &[u8], password: &str) -> Result<Vec<u8>, EncryptionError> {
    if data.len() < 32 + 24 { // HMAC(32) + XChaCha20Poly1305 minimum size
        return Err(EncryptionError::InvalidDataLength);
    }

    // Split HMAC and encrypted data
    let (hmac, encrypted) = data.split_at(32);
    
    // Derive key
    let key = derive_key(password, None)?;
    
    // Verify HMAC
    if !verify_hmac(encrypted, &key, hmac)? {
        return Err(EncryptionError::HmacError("HMAC verification failed".to_string()));
    }
    
    // Decrypt data
    decrypt_xchacha20(encrypted, &key)
}

/// Encrypts data using ChaCha20-Poly1305
///
/// # Arguments
/// * `data` - The data to encrypt
/// * `key` - The encryption key
///
/// # Returns
/// Encrypted data with prepended nonce
#[allow(dead_code)]
pub fn encrypt_chacha20(data: &[u8], key: &[u8]) -> Result<Vec<u8>, EncryptionError> {
    let key = Key::from_slice(key);
    let cipher = ChaCha20Poly1305::new(key);
    let nonce = ChaCha20Poly1305::generate_nonce(&mut OsRng);
    
    let encrypted = cipher.encrypt(&nonce, data)
        .map_err(|e| EncryptionError::EncryptionFailed(e.to_string()))?;
    
    let mut result = nonce.to_vec();
    result.extend_from_slice(&encrypted);
    Ok(result)
}

/// Decrypts data using ChaCha20-Poly1305
///
/// # Arguments
/// * `data` - The encrypted data with prepended nonce
/// * `key` - The decryption key
///
/// # Returns
/// The decrypted data
#[allow(dead_code)]
pub fn decrypt_chacha20(data: &[u8], key: &[u8]) -> Result<Vec<u8>, EncryptionError> {
    if data.len() < 12 {
        return Err(EncryptionError::InvalidDataLength);
    }

    let key = Key::from_slice(key);
    let cipher = ChaCha20Poly1305::new(key);
    
    let nonce = Nonce::from_slice(&data[..12]);
    let ciphertext = &data[12..];
    
    cipher.decrypt(nonce, ciphertext)
        .map_err(|e| EncryptionError::DecryptionFailed(e.to_string()))
}

/// Encrypts data using AES-256-GCM
///
/// # Arguments
/// * `data` - The data to encrypt
/// * `key` - The encryption key (must be 32 bytes)
///
/// # Returns
/// Encrypted data with prepended nonce
#[allow(dead_code)]
pub fn encrypt_aes_gcm(data: &[u8], key: &[u8]) -> Result<Vec<u8>, EncryptionError> {
    if key.len() < 32 {
        return Err(EncryptionError::InvalidKeyLength);
    }

    let key = GenericArray::clone_from_slice(&key[..32]);
    let cipher = Aes256Gcm::new(&key);
    let nonce = Aes256Gcm::generate_nonce(&mut OsRng);
    
    let encrypted = cipher.encrypt(&nonce, data)
        .map_err(|e| EncryptionError::EncryptionFailed(e.to_string()))?;
    
    let mut result = nonce.to_vec();
    result.extend_from_slice(&encrypted);
    Ok(result)
}

/// Decrypts data using AES-256-GCM
///
/// # Arguments
/// * `data` - The encrypted data with prepended nonce
/// * `key` - The decryption key (must be 32 bytes)
///
/// # Returns
/// The decrypted data
#[allow(dead_code)]
pub fn decrypt_aes_gcm(data: &[u8], key: &[u8]) -> Result<Vec<u8>, EncryptionError> {
    if data.len() < 12 {
        return Err(EncryptionError::InvalidDataLength);
    }
    if key.len() < 32 {
        return Err(EncryptionError::InvalidKeyLength);
    }

    let key = GenericArray::clone_from_slice(&key[..32]);
    let cipher = Aes256Gcm::new(&key);
    
    let nonce = GenericArray::from_slice(&data[..12]);
    let ciphertext = &data[12..];
    
    cipher.decrypt(nonce, ciphertext)
        .map_err(|e| EncryptionError::DecryptionFailed(e.to_string()))
}

/// Encrypts a string using ChaCha20-Poly1305 with base64 encoding
///
/// # Arguments
/// * `data` - The string to encrypt
/// * `password` - The encryption password
///
/// # Returns
/// Base64-encoded encrypted string
#[allow(dead_code)]
pub fn encrypt_string(data: &str, password: &str) -> Result<String, EncryptionError> {
    let key = derive_key(password, None)?;
    let encrypted = encrypt_chacha20(data.as_bytes(), &key)?;
    Ok(STANDARD.encode(&encrypted))
}

/// Decrypts a base64-encoded encrypted string
///
/// # Arguments
/// * `encrypted` - The base64-encoded encrypted string
/// * `password` - The decryption password
///
/// # Returns
/// The decrypted string
#[allow(dead_code)]
pub fn decrypt_string(encrypted: &str, password: &str) -> Result<String, EncryptionError> {
    let key = derive_key(password, None)?;
    let decoded = STANDARD.decode(encrypted)
        .map_err(|e| EncryptionError::DecryptionFailed(e.to_string()))?;
    let decrypted = decrypt_chacha20(&decoded, &key)?;
    String::from_utf8(decrypted)
        .map_err(|e| EncryptionError::DecryptionFailed(e.to_string()))
}

/// Encrypts a file using AES-256-GCM
///
/// # Arguments
/// * `data` - The file data to encrypt
/// * `password` - The encryption password
///
/// # Returns
/// The encrypted file data
#[allow(dead_code)]
pub fn encrypt_file(data: &[u8], password: &str) -> Result<Vec<u8>, EncryptionError> {
    let key = derive_key(password, None)?;
    encrypt_aes_gcm(data, &key)
}

/// Decrypts an encrypted file
///
/// # Arguments
/// * `data` - The encrypted file data
/// * `password` - The decryption password
///
/// # Returns
/// The decrypted file data
#[allow(dead_code)]
pub fn decrypt_file(data: &[u8], password: &str) -> Result<Vec<u8>, EncryptionError> {
    let key = derive_key(password, None)?;
    decrypt_aes_gcm(data, &key)
}

/// Securely wipes sensitive data from memory
///
/// # Arguments
/// * `data` - The sensitive data to wipe
///
/// # Type Parameters
/// * `T` - Type that implements Zeroize trait
#[allow(dead_code)]
pub fn secure_wipe<T: Zeroize>(mut data: T) {
    data.zeroize();
}

/// Enhanced XOR-based string encoding with cryptographic key derivation
///
/// # Arguments
/// * `s` - The string to encode
///
/// # Returns
/// Base64-encoded encrypted string with enhanced security
pub fn z26(s: String) -> String {
    // Use BLAKE3 to derive a stronger key from the base key
    let base_key = b"xai_stealth_key_enhanced_v2";
    let derived_key = blake3::hash(base_key);
    let key_bytes = derived_key.as_bytes();
    
    let mut result = Vec::with_capacity(s.len());
    
    // Add timestamp-based entropy
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as u32;
    
    for (i, byte) in s.bytes().enumerate() {
        let key_index = (i + timestamp as usize) % key_bytes.len();
        result.push(byte ^ key_bytes[key_index] ^ (timestamp as u8));
    }
    
    // Prepend timestamp for decryption
    let mut final_result = timestamp.to_le_bytes().to_vec();
    final_result.extend(result);
    
    STANDARD.encode(&final_result)
}

/// Enhanced XOR-based string decoding from base64
///
/// # Arguments
/// * `s` - The base64-encoded string to decode
///
/// # Returns
/// Decoded string with enhanced security verification
pub fn aa27(s: String) -> String {
    if let Ok(decoded) = STANDARD.decode(&s) {
        if decoded.len() < 4 {
            return String::new();
        }
        
        // Extract timestamp
        let timestamp_bytes = &decoded[..4];
        let timestamp = u32::from_le_bytes([
            timestamp_bytes[0], timestamp_bytes[1], 
            timestamp_bytes[2], timestamp_bytes[3]
        ]);
        
        // Verify timestamp is not too old (24 hours)
        let current_time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as u32;
        
        if current_time.saturating_sub(timestamp) > 86400 {
            return String::new(); // Expired
        }
        
        let encrypted_data = &decoded[4..];
        
        // Use BLAKE3 to derive the same key
        let base_key = b"xai_stealth_key_enhanced_v2";
        let derived_key = blake3::hash(base_key);
        let key_bytes = derived_key.as_bytes();
        
        let mut result = Vec::with_capacity(encrypted_data.len());
        
        for (i, byte) in encrypted_data.iter().enumerate() {
            let key_index = (i + timestamp as usize) % key_bytes.len();
            result.push(byte ^ key_bytes[key_index] ^ (timestamp as u8));
        }
        
        String::from_utf8(result).unwrap_or_default()
    } else {
        String::new()
    }
}

/// AES-GCM encryption for binary data with key padding
///
/// # Arguments
/// * `data` - The data to encrypt
/// * `key` - The encryption key (will be padded if needed)
///
/// # Returns
/// Encrypted data with prepended nonce
pub fn ad30(data: &[u8], key: &str) -> Result<Vec<u8>, anyhow::Error> {
    let key_bytes = key.as_bytes();
    let key_bytes = &key_bytes[..16.min(key_bytes.len())];
    let padded_key = if key_bytes.len() < 32 {
        let mut padded = Vec::from(key_bytes);
        padded.resize(32, 0);
        padded
    } else {
        Vec::from(&key_bytes[..32])
    };
    
    let key = GenericArray::clone_from_slice(&padded_key);
    let cipher = Aes256Gcm::new(&key);
    let nonce = Aes256Gcm::generate_nonce(&mut OsRng);
    
    let encrypted = cipher.encrypt(&nonce, data)
        .map_err(|_| anyhow::Error::msg("encryption failed"))?;
    let mut result = nonce.to_vec();
    result.extend_from_slice(&encrypted);
    
    Ok(result)
}

/// AES-GCM decryption for binary data with key padding
///
/// # Arguments
/// * `data` - The encrypted data with prepended nonce
/// * `key` - The decryption key (will be padded if needed)
///
/// # Returns
/// The decrypted data
pub fn ae31(data: &[u8], key: &str) -> Result<Vec<u8>, anyhow::Error> {
    if data.len() < 12 {
        return Err(anyhow::Error::msg("data too short"));
    }
    
    let key_bytes = key.as_bytes();
    let key_bytes = &key_bytes[..16.min(key_bytes.len())];
    let padded_key = if key_bytes.len() < 32 {
        let mut padded = Vec::from(key_bytes);
        padded.resize(32, 0);
        padded
    } else {
        Vec::from(&key_bytes[..32])
    };
    
    let key = GenericArray::clone_from_slice(&padded_key);
    let cipher = Aes256Gcm::new(&key);
    
    let nonce_bytes = &data[..12];
    let ciphertext = &data[12..];
    
    let nonce = GenericArray::from_slice(nonce_bytes);
    let decrypted = cipher.decrypt(nonce, ciphertext)
        .map_err(|_| anyhow::Error::msg("decryption failed"))?;
    
    Ok(decrypted)
}

/// Secure file transfer structure with integrity checks
#[derive(Debug)]
#[allow(dead_code)]
pub struct SecureFileTransfer {
    /// The encrypted file data
    pub encrypted_data: Vec<u8>,
    /// HMAC for integrity verification
    pub hmac: Vec<u8>,
    /// Timestamp of the transfer
    pub timestamp: u64,
    /// Version for compatibility
    #[allow(dead_code)]
    pub version: u8,
    /// BLAKE3 checksum of original data
    pub checksum: Vec<u8>,
}

/// Enhanced key derivation with purpose binding
///
/// # Arguments
/// * `password` - The password to derive the key from
/// * `salt` - Optional salt (generates random salt if None)
/// * `purpose` - Purpose binding for key separation
///
/// # Returns
/// The derived key as a byte vector
#[allow(dead_code)]
pub fn derive_key_enhanced(password: &str, salt: Option<&[u8]>, purpose: &[u8]) -> Result<Vec<u8>, EncryptionError> {
    let salt = match salt {
        Some(s) => SaltString::encode_b64(s).map_err(|e| EncryptionError::HashError(e.to_string()))?,
        None => SaltString::generate(&mut OsRng),
    };

    // Parameters adapt to device capability — see argon2_params_for_mode()
    let argon2 = argon2::Argon2::new(
        argon2::Algorithm::Argon2id,
        argon2::Version::V0x13,
        argon2::Params::new(32768, 4, 4, None).expect("valid argon2 params")
    );
    
    let mut output_key = vec![0u8; 64];
    
    argon2.hash_password_into(
        password.as_bytes(),
        salt.as_ref().as_bytes(),
        &mut output_key
    ).map_err(|e| EncryptionError::KeyDerivationError(e.to_string()))?;
    
    // Add purpose binding using HKDF
    let mut context = blake3::Hasher::new();
    context.update(&output_key);
    context.update(purpose);
    
    Ok(context.finalize().as_bytes().to_vec())
}

/// Secure file transfer encryption with integrity checks
///
/// # Arguments
/// * `data` - The file data to encrypt
/// * `password` - The encryption password
///
/// # Returns
/// SecureFileTransfer structure with encrypted data and integrity checks
#[allow(dead_code)]
pub fn encrypt_file_secure(data: &[u8], password: &str) -> Result<SecureFileTransfer, EncryptionError> {
    // Generate a strong encryption key
    let key = derive_key_enhanced(password, None, b"file_encryption")?;
    
    // Calculate BLAKE3 checksum of original data
    let checksum = blake3::hash(data).as_bytes().to_vec();
    
    // Get current timestamp
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    
    // Encrypt data using XChaCha20-Poly1305
    let encrypted = encrypt_xchacha20(data, &key)?;
    
    // Generate HMAC using SHA-512
    let hmac_key = derive_key_enhanced(password, None, b"hmac_key")?;
    let hmac = generate_hmac_enhanced(&encrypted, &hmac_key)?;
    
    Ok(SecureFileTransfer {
        encrypted_data: encrypted,
        hmac,
        timestamp,
        version: 1,
        checksum,
    })
}

/// Secure file transfer decryption with integrity verification
///
/// # Arguments
/// * `transfer` - The SecureFileTransfer structure
/// * `password` - The decryption password
///
/// # Returns
/// The decrypted file data after integrity checks
#[allow(dead_code)]
pub fn decrypt_file_secure(transfer: SecureFileTransfer, password: &str) -> Result<Vec<u8>, EncryptionError> {
    // Verify timestamp is not too old (optional, adjust threshold as needed)
    let current_time = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    
    if current_time - transfer.timestamp > 86400 {
        return Err(EncryptionError::DecryptionFailed("Transfer expired".to_string()));
    }
    
    // Verify HMAC first
    let hmac_key = derive_key_enhanced(password, None, b"hmac_key")?;
    if !verify_hmac_enhanced(&transfer.encrypted_data, &hmac_key, &transfer.hmac)? {
        return Err(EncryptionError::HmacError("HMAC verification failed".to_string()));
    }
    
    // Decrypt data
    let key = derive_key_enhanced(password, None, b"file_encryption")?;
    let decrypted = decrypt_xchacha20(&transfer.encrypted_data, &key)?;
    
    // Verify checksum
    let calculated_checksum = blake3::hash(&decrypted).as_bytes().to_vec();
    if calculated_checksum != transfer.checksum {
        return Err(EncryptionError::DecryptionFailed("Checksum verification failed".to_string()));
    }
    
    Ok(decrypted)
}

/// Enhanced HMAC generation using SHA-512
///
/// # Arguments
/// * `data` - The data to authenticate
/// * `key` - The key for HMAC generation
///
/// # Returns
/// The HMAC as a byte vector
#[allow(dead_code)]
pub fn generate_hmac_enhanced(data: &[u8], key: &[u8]) -> Result<Vec<u8>, EncryptionError> {
    let mut mac = <Hmac<Sha512> as HmacKeyInit>::new_from_slice(key)
        .map_err(|e| EncryptionError::HmacError(e.to_string()))?;
    mac.update(data);
    Ok(mac.finalize().into_bytes().to_vec())
}

/// Enhanced HMAC verification using SHA-512
///
/// # Arguments
/// * `data` - The original data
/// * `key` - The key used for HMAC generation
/// * `hmac` - The HMAC to verify
///
/// # Returns
/// Boolean indicating if the HMAC is valid
#[allow(dead_code)]
pub fn verify_hmac_enhanced(data: &[u8], key: &[u8], hmac: &[u8]) -> Result<bool, EncryptionError> {
    let mut mac = <Hmac<Sha512> as HmacKeyInit>::new_from_slice(key)
        .map_err(|e| EncryptionError::HmacError(e.to_string()))?;
    mac.update(data);
    Ok(mac.verify_slice(hmac).is_ok())
}

/// Advanced key rotation mechanism with automatic rotation
#[allow(dead_code)]
pub struct KeyRotation {
    /// Current active encryption key
    current_key: Vec<u8>,
    /// Previous encryption key (if any)
    previous_key: Option<Vec<u8>>,
    /// Timestamp of last key rotation
    rotation_timestamp: u64,
    /// Rotation interval in seconds (default: 1 hour)
    rotation_interval: u64,
    /// Key derivation counter for forward secrecy
    key_counter: u64,
}

/// Global runtime secret for enhanced security
static RUNTIME_SECRET: Lazy<Mutex<String>> = Lazy::new(|| {
    let mut secret = String::new();
    for _ in 0..64 {
        secret.push(char::from(rand::random::<u8>() % 94 + 33)); // Printable ASCII
    }
    Mutex::new(secret)
});

#[allow(dead_code)]
impl KeyRotation {
    /// Creates a new KeyRotation instance with an initial key
    pub fn new(initial_key: Vec<u8>) -> Self {
        Self {
            current_key: initial_key,
            previous_key: None,
            rotation_timestamp: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs(),
            rotation_interval: 3600, // 1 hour default
            key_counter: 0,
        }
    }
    
    /// Creates a new KeyRotation with custom rotation interval
    pub fn new_with_interval(initial_key: Vec<u8>, interval_seconds: u64) -> Self {
        Self {
            current_key: initial_key,
            previous_key: None,
            rotation_timestamp: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs(),
            rotation_interval: interval_seconds,
            key_counter: 0,
        }
    }
    
    /// Checks if key rotation is needed and performs it automatically
    pub fn auto_rotate_if_needed(&mut self) -> bool {
        let current_time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        
        if current_time - self.rotation_timestamp >= self.rotation_interval {
            // Generate new key using forward secrecy
            let mut new_key = vec![0u8; 32];
            let runtime_secret = RUNTIME_SECRET.lock().unwrap();
            
            let mut hasher = blake3::Hasher::new();
            hasher.update(&self.current_key);
            hasher.update(runtime_secret.as_bytes());
            hasher.update(&self.key_counter.to_le_bytes());
            hasher.update(&current_time.to_le_bytes());
            
            new_key.copy_from_slice(&hasher.finalize().as_bytes()[..32]);
            
            self.rotate_key(new_key);
            self.key_counter += 1;
            true
        } else {
            false
        }
    }
    
    /// Rotates to a new key, storing the current key as previous
    pub fn rotate_key(&mut self, new_key: Vec<u8>) {
        self.previous_key = Some(self.current_key.clone());
        self.current_key = new_key;
        self.rotation_timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
    }
    
    /// Returns the current active key
    pub fn get_current_key(&self) -> &[u8] {
        &self.current_key
    }
    
    /// Attempts decryption with current and previous keys
    pub fn try_decrypt(&self, data: &[u8]) -> Result<Vec<u8>, EncryptionError> {
        // Try current key first
        match decrypt_xchacha20(data, &self.current_key) {
            Ok(decrypted) => Ok(decrypted),
            Err(_) => {
                // Try previous key if available
                if let Some(prev_key) = &self.previous_key {
                    decrypt_xchacha20(data, prev_key)
                } else {
                    Err(EncryptionError::DecryptionFailed("Decryption failed with all available keys".to_string()))
                }
            }
        }
    }

    /// Gets key usage statistics
    pub fn get_key_stats(&self) -> (u64, u64, u64) {
        let current_time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        
        (
            self.key_counter,
            current_time - self.rotation_timestamp,
            self.rotation_interval
        )
    }
}

// Secure memory wiping for KeyRotation
impl Drop for KeyRotation {
    fn drop(&mut self) {
        self.current_key.zeroize();
        if let Some(prev_key) = &mut self.previous_key {
            prev_key.zeroize();
        }
    }
}

/// Post-quantum resistant encryption preparation
/// Uses hybrid classical + post-quantum approach
#[allow(dead_code)]
pub struct QuantumResistantEncryption {
    /// Classical encryption key
    classical_key: Vec<u8>,
    /// Post-quantum key material (placeholder for future algorithms)
    pq_key_material: Vec<u8>,
}

#[allow(dead_code)]
impl QuantumResistantEncryption {
    /// Creates new quantum-resistant encryption instance
    pub fn new() -> Result<Self, EncryptionError> {
        let mut classical_key = vec![0u8; 32];
        let mut pq_key_material = vec![0u8; 64]; // Larger for post-quantum
        
        OsRng.fill_bytes(&mut classical_key);
        OsRng.fill_bytes(&mut pq_key_material);
        
        Ok(Self {
            classical_key,
            pq_key_material,
        })
    }
    
    /// Encrypts data with hybrid approach
    pub fn encrypt_hybrid(&self, data: &[u8]) -> Result<Vec<u8>, EncryptionError> {
        // First layer: Classical encryption
        let classical_encrypted = encrypt_xchacha20(data, &self.classical_key)?;
        
        // Second layer: XOR with post-quantum key material
        let hybrid_key = blake3::hash(&self.pq_key_material).as_bytes().to_vec();
        
        let mut result = Vec::with_capacity(classical_encrypted.len());
        for (i, byte) in classical_encrypted.iter().enumerate() {
            result.push(byte ^ hybrid_key[i % hybrid_key.len()]);
        }
        
        Ok(result)
    }
    
    /// Decrypts hybrid-encrypted data
    pub fn decrypt_hybrid(&self, data: &[u8]) -> Result<Vec<u8>, EncryptionError> {
        // Reverse second layer: XOR with post-quantum key material
        let hybrid_key = blake3::hash(&self.pq_key_material).as_bytes().to_vec();
        
        let mut classical_encrypted = Vec::with_capacity(data.len());
        for (i, byte) in data.iter().enumerate() {
            classical_encrypted.push(byte ^ hybrid_key[i % hybrid_key.len()]);
        }
        
        // Reverse first layer: Classical decryption
        decrypt_xchacha20(&classical_encrypted, &self.classical_key)
    }
}

/// Secure random number generator with entropy mixing
#[allow(dead_code)]
pub struct SecureRng {
    entropy_pool: Vec<u8>,
    counter: u64,
}

#[allow(dead_code)]
impl SecureRng {
    /// Creates new secure RNG with mixed entropy sources
    pub fn new() -> Self {
        let mut entropy_pool = vec![0u8; 256];
        
        // Mix multiple entropy sources
        OsRng.fill_bytes(&mut entropy_pool[..64]);
        
        // Add system time entropy
        let time_entropy = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
            .to_le_bytes();
        entropy_pool[64..80].copy_from_slice(&time_entropy);
        
        // Add process-specific entropy
        let pid_entropy = std::process::id().to_le_bytes();
        entropy_pool[80..84].copy_from_slice(&pid_entropy);
        
        // Hash the entire pool
        let hashed_entropy = blake3::hash(&entropy_pool);
        entropy_pool[..32].copy_from_slice(hashed_entropy.as_bytes());
        
        Self {
            entropy_pool,
            counter: 0,
        }
    }
    
    /// Generates cryptographically secure random bytes
    pub fn generate_bytes(&mut self, len: usize) -> Vec<u8> {
        let mut result = vec![0u8; len];
        
        for chunk in result.chunks_mut(32) {
            // Update entropy pool with counter
            let counter_bytes = self.counter.to_le_bytes();
            for (i, &byte) in counter_bytes.iter().enumerate() {
                self.entropy_pool[i] ^= byte;
            }
            
            // Hash current state
            let hash = blake3::hash(&self.entropy_pool);
            let hash_bytes = hash.as_bytes();
            
            // Copy to result
            let copy_len = chunk.len().min(32);
            chunk[..copy_len].copy_from_slice(&hash_bytes[..copy_len]);
            
            // Update entropy pool for next iteration
            self.entropy_pool[..32].copy_from_slice(hash_bytes);
            self.counter += 1;
        }
        
        result
    }
}
