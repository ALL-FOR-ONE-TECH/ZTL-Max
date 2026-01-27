//! # Constant-Time Cryptographic Operations
//! 
//! This module provides constant-time comparison and selection functions to prevent
//! timing attacks in cryptographic operations. All functions in this module are designed
//! to execute in constant time regardless of input values.
//! 
//! ## Why Constant-Time?
//! 
//! Timing attacks exploit the fact that comparisons often short-circuit (return early)
//! when they find a difference. An attacker measuring execution time can deduce information
//! about secret values. Constant-time operations always take the same amount of time,
//! preventing this class of attacks.
//! 
//! ## Usage
//! 
//! ```rust
//! use crate::security::constant_time::*;
//! 
//! // Compare two byte slices in constant time
//! let secret = b"secret_password";
//! let provided = b"secret_password";
//! assert!(constant_time_compare(secret, provided));
//! 
//! // HMAC verification
//! let hmac_valid = constant_time_hmac_verify(&data, &key, &hmac)?;
//! ```

use hmac::{Hmac, Mac, digest::KeyInit};
use sha2::{Sha256, Sha512};
use crate::security::encryption::EncryptionError;

/// Constant-time comparison of two byte slices
/// 
/// This function compares two byte slices in constant time, meaning the execution
/// time does not depend on where the first difference occurs. This prevents timing
/// attacks that could leak information about secret values.
/// 
/// # Arguments
/// * `a` - First byte slice
/// * `b` - Second byte slice
/// 
/// # Returns
/// `true` if slices are equal, `false` otherwise
/// 
/// # Security
/// - Always compares all bytes, even if difference found early
/// - Execution time depends only on slice length, not content
/// - Safe to use for comparing passwords, HMACs, and other secrets
/// 
/// # Example
/// ```rust
/// let secret = b"my_secret_key";
/// let provided = b"my_secret_key";
/// assert!(constant_time_compare(secret, provided));
/// ```
pub fn constant_time_compare(a: &[u8], b: &[u8]) -> bool {
    // Different lengths means not equal, but we still need constant time
    if a.len() != b.len() {
        // Compare against dummy data to maintain constant time
        let dummy = vec![0u8; a.len()];
        let _ = subtle::ConstantTimeEq::ct_eq(a, &dummy);
        return false;
    }
    
    // Use subtle crate's constant-time comparison
    use subtle::ConstantTimeEq;
    a.ct_eq(b).into()
}

/// Constant-time HMAC-SHA256 verification
/// 
/// Verifies an HMAC in constant time to prevent timing attacks. This is crucial
/// for authentication where timing differences could leak information about valid
/// vs invalid HMACs.
/// 
/// # Arguments
/// * `data` - The data that was authenticated
/// * `key` - The HMAC key
/// * `expected_hmac` - The HMAC tag to verify against
/// 
/// # Returns
/// `Ok(true)` if HMAC is valid, `Ok(false)` if invalid, `Err` on error
/// 
/// # Security
/// - Uses constant-time comparison for HMAC verification
/// - Prevents timing attacks that could leak HMAC validity
/// 
/// # Example
/// ```rust
/// let valid = constant_time_hmac_verify(&data, &key, &hmac)?;
/// if valid {
///     // HMAC is valid, data is authenticated
/// }
/// ```
pub fn constant_time_hmac_verify(
    data: &[u8],
    key: &[u8],
    expected_hmac: &[u8]
) -> Result<bool, EncryptionError> {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(key)
        .map_err(|e| EncryptionError::HmacError(e.to_string()))?;
    
    mac.update(data);
    
    // Get computed HMAC
    let computed_hmac = mac.finalize().into_bytes();
    
    // Constant-time comparison
    Ok(constant_time_compare(&computed_hmac, expected_hmac))
}

/// Constant-time HMAC-SHA512 verification (enhanced version)
/// 
/// Similar to `constant_time_hmac_verify` but uses SHA-512 for stronger security.
/// Recommended for high-security applications.
/// 
/// # Arguments
/// * `data` - The data that was authenticated
/// * `key` - The HMAC key
/// * `expected_hmac` - The HMAC tag to verify against
/// 
/// # Returns
/// `Ok(true)` if HMAC is valid, `Ok(false)` if invalid, `Err` on error
pub fn constant_time_hmac_verify_sha512(
    data: &[u8],
    key: &[u8],
    expected_hmac: &[u8]
) -> Result<bool, EncryptionError> {
    let mut mac = <Hmac<Sha512> as KeyInit>::new_from_slice(key)
        .map_err(|e| EncryptionError::HmacError(e.to_string()))?;
    
    mac.update(data);
    
    // Get computed HMAC
    let computed_hmac = mac.finalize().into_bytes();
    
    // Constant-time comparison
    Ok(constant_time_compare(&computed_hmac, expected_hmac))
}

/// Constant-time conditional selection
/// 
/// Selects one of two byte slices based on a condition, in constant time.
/// This prevents timing attacks that could leak which branch was taken.
/// 
/// # Arguments
/// * `condition` - Selection condition (true = select `if_true`, false = select `if_false`)
/// * `if_true` - Byte slice to return if condition is true
/// * `if_false` - Byte slice to return if condition is false
/// 
/// # Returns
/// The selected byte slice (cloned)
/// 
/// # Security
/// - Execution time independent of condition value
/// - Both slices are always accessed
/// - Safe for conditional key/secret selection
/// 
/// # Example
/// ```rust
/// let key = constant_time_select(use_primary, &primary_key, &backup_key);
/// ```
pub fn constant_time_select(condition: bool, if_true: &[u8], if_false: &[u8]) -> Vec<u8> {
    use subtle::{Choice, ConditionallySelectable};
    
    // Convert bool to Choice (constant-time boolean)
    let choice = Choice::from(condition as u8);
    
    let mut result = vec![0u8; if_true.len().max(if_false.len())];
    
    // Constant-time selection for each byte
    for i in 0..result.len() {
        let true_byte = if i < if_true.len() { if_true[i] } else { 0 };
        let false_byte = if i < if_false.len() { if_false[i] } else { 0 };
        
        result[i] = u8::conditional_select(&false_byte, &true_byte, choice);
    }
    
    result
}

/// Constant-time equality check for u64 values
/// 
/// Compares two u64 values in constant time. Useful for comparing timestamps,
/// counters, or other numeric secrets.
/// 
/// # Arguments
/// * `a` - First value
/// * `b` - Second value
/// 
/// # Returns
/// `true` if values are equal, `false` otherwise
pub fn constant_time_u64_eq(a: u64, b: u64) -> bool {
    use subtle::ConstantTimeEq;
    a.ct_eq(&b).into()
}

/// Constant-time greater-than comparison for u64
/// 
/// Returns whether `a > b` in constant time. Useful for timestamp validation
/// without leaking timing information.
/// 
/// # Arguments
/// * `a` - First value
/// * `b` - Second value
/// 
/// # Returns
/// `true` if a > b, `false` otherwise
pub fn constant_time_u64_gt(a: u64, b: u64) -> bool {
    use subtle::ConstantTimeGreater;
    a.ct_gt(&b).into()
}

/// Constant-time less-than comparison for u64
/// 
/// Returns whether `a < b` in constant time.
/// 
/// # Arguments
/// * `a` - First value
/// * `b` - Second value
/// 
/// # Returns
/// `true` if a < b, `false` otherwise
pub fn constant_time_u64_lt(a: u64, b: u64) -> bool {
    use subtle::ConstantTimeLess;
    a.ct_lt(&b).into()
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[test]
    fn test_constant_time_compare_equal() {
        let a = b"test_data_12345";
        let b = b"test_data_12345";
        assert!(constant_time_compare(a, b));
    }
    
    #[test]
    fn test_constant_time_compare_different() {
        let a = b"test_data_12345";
        let b = b"test_data_99999";
        assert!(!constant_time_compare(a, b));
    }
    
    #[test]
    fn test_constant_time_compare_different_lengths() {
        let a = b"short";
        let b = b"much_longer_string";
        assert!(!constant_time_compare(a, b));
    }
    
    #[test]
    fn test_constant_time_hmac_verify() {
        let data = b"important_data";
        let key = b"secret_key_12345678901234567890123456789012";
        
        // Generate HMAC
        use crate::security::encryption::generate_hmac;
        let hmac = generate_hmac(data, key).unwrap();
        
        // Verify with correct HMAC
        assert!(constant_time_hmac_verify(data, key, &hmac).unwrap());
        
        // Verify with incorrect HMAC
        let mut wrong_hmac = hmac.clone();
        wrong_hmac[0] ^= 0xFF;
        assert!(!constant_time_hmac_verify(data, key, &wrong_hmac).unwrap());
    }
    
    #[test]
    fn test_constant_time_select() {
        let option_a = b"option_a";
        let option_b = b"option_b";
        
        let result_true = constant_time_select(true, option_a, option_b);
        assert_eq!(&result_true[..option_a.len()], option_a);
        
        let result_false = constant_time_select(false, option_a, option_b);
        assert_eq!(&result_false[..option_b.len()], option_b);
    }
    
    #[test]
    fn test_constant_time_u64_comparisons() {
        assert!(constant_time_u64_eq(12345, 12345));
        assert!(!constant_time_u64_eq(12345, 54321));
        
        assert!(constant_time_u64_gt(100, 50));
        assert!(!constant_time_u64_gt(50, 100));
        assert!(!constant_time_u64_gt(50, 50));
        
        assert!(constant_time_u64_lt(50, 100));
        assert!(!constant_time_u64_lt(100, 50));
        assert!(!constant_time_u64_lt(50, 50));
    }
}
