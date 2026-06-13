use aes_gcm::{Aes256Gcm, KeyInit, aead::Aead};
use rand::{RngCore, thread_rng};
use sha2::Sha256;
use pbkdf2::pbkdf2_hmac;
use anyhow::{anyhow, Result};

pub const MAGIC_BYTES: &[u8] = b"CHAT1";
pub const SALT_LEN: usize = 16;
pub const NONCE_LEN: usize = 12;
pub const ITERATIONS: u32 = 100_000;

/// Encrypts raw ZIP payload into the secure `.chat` binary container format.
/// File layout: [ "CHAT1" magic (5B) ] [ Salt (16B) ] [ Nonce (12B) ] [ Encrypted Cipher + Tag ]
pub fn encrypt_chat(zip_payload: &[u8], password: &str) -> Result<Vec<u8>> {
    let mut salt = [0u8; SALT_LEN];
    let mut nonce = [0u8; NONCE_LEN];
    
    let mut rng = thread_rng();
    rng.fill_bytes(&mut salt);
    rng.fill_bytes(&mut nonce);
    
    // Derive key using PBKDF2-HMAC-SHA256
    let mut key = [0u8; 32];
    pbkdf2_hmac::<Sha256>(password.as_bytes(), &salt, ITERATIONS, &mut key);
    
    // Initialize AES-256-GCM cipher
    let cipher = Aes256Gcm::new_from_slice(&key)
        .map_err(|e| anyhow!("Cipher initialization failed: {}", e))?;
    
    // Encrypt the ZIP bytes
    let encrypted_data = cipher.encrypt(nonce.as_slice().into(), zip_payload)
        .map_err(|e| anyhow!("Encryption failed: {}", e))?;
        
    // Construct final container
    let mut container = Vec::with_capacity(MAGIC_BYTES.len() + SALT_LEN + NONCE_LEN + encrypted_data.len());
    container.extend_from_slice(MAGIC_BYTES);
    container.extend_from_slice(&salt);
    container.extend_from_slice(&nonce);
    container.extend_from_slice(&encrypted_data);
    
    Ok(container)
}

/// Decrypts a `.chat` container back to raw ZIP bytes.
pub fn decrypt_chat(chat_container: &[u8], password: &str) -> Result<Vec<u8>> {
    let header_min_len = MAGIC_BYTES.len() + SALT_LEN + NONCE_LEN;
    if chat_container.len() < header_min_len {
        return Err(anyhow!("Invalid chat container: file is too small"));
    }
    
    // Verify magic bytes
    if &chat_container[..MAGIC_BYTES.len()] != MAGIC_BYTES {
        return Err(anyhow!("Invalid chat container: missing magic header"));
    }
    
    // Extract salt, nonce, and ciphertext
    let salt = &chat_container[MAGIC_BYTES.len() .. MAGIC_BYTES.len() + SALT_LEN];
    let nonce = &chat_container[MAGIC_BYTES.len() + SALT_LEN .. header_min_len];
    let ciphertext = &chat_container[header_min_len..];
    
    // Derive key
    let mut key = [0u8; 32];
    pbkdf2_hmac::<Sha256>(password.as_bytes(), salt, ITERATIONS, &mut key);
    
    // Decrypt
    let cipher = Aes256Gcm::new_from_slice(&key)
        .map_err(|e| anyhow!("Cipher initialization failed: {}", e))?;
        
    let decrypted_data = cipher.decrypt(nonce.into(), ciphertext)
        .map_err(|_| anyhow!("Decryption failed: Incorrect password or corrupted data"))?;
        
    Ok(decrypted_data)
}
