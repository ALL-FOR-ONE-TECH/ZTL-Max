//! # Shamir's Secret Sharing
//!
//! Splits a secret (e.g. a backup encryption key) into N shares over GF(256)
//! such that any K shares can reconstruct the original, but K-1 shares reveal
//! nothing about it (information-theoretic security).
//!
//! ## Example
//! ```rust
//! use crate::backup::shamir::{split, reconstruct};
//!
//! let secret = b"my-32-byte-backup-key-xxxxxxxxxxxx";
//! let shares = split(secret, 3, 5).unwrap();   // 3-of-5
//!
//! // Reconstruct from any 3 shares
//! let recovered = reconstruct(&shares[..3]).unwrap();
//! assert_eq!(recovered, secret);
//! ```

use rand::RngCore;
use zeroize::{Zeroize, ZeroizeOnDrop};

// ─── Types ────────────────────────────────────────────────────────────────────

/// A single share of a split secret.
#[derive(Clone, Debug)]
pub struct Share {
    /// Share index (1-indexed, 1..=N).
    pub index: u8,
    /// The actual share bytes — same length as the original secret.
    pub data: Vec<u8>,
    /// Minimum shares needed to reconstruct.
    pub threshold: u8,
    /// Total shares generated.
    pub total: u8,
}

impl Zeroize for Share {
    fn zeroize(&mut self) {
        self.data.zeroize();
    }
}

impl Drop for Share {
    fn drop(&mut self) {
        self.zeroize();
    }
}

#[derive(Debug)]
pub enum ShamirError {
    TooFewShares { need: u8, have: usize },
    InvalidShare(String),
    EmptySecret,
    InvalidParams(String),
}

impl std::fmt::Display for ShamirError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooFewShares { need, have } =>
                write!(f, "Need {} shares to reconstruct, only have {}", need, have),
            Self::InvalidShare(s) => write!(f, "Invalid share: {}", s),
            Self::EmptySecret => write!(f, "Secret cannot be empty"),
            Self::InvalidParams(s) => write!(f, "Invalid params: {}", s),
        }
    }
}

// ─── Public API ───────────────────────────────────────────────────────────────

/// Split `secret` into `n` shares, requiring `k` to reconstruct.
///
/// # Panics
/// Panics if k > n, n < 2, or k < 2.
pub fn split(secret: &[u8], k: u8, n: u8) -> Result<Vec<Share>, ShamirError> {
    if secret.is_empty() {
        return Err(ShamirError::EmptySecret);
    }
    if k < 2 || n < 2 {
        return Err(ShamirError::InvalidParams("k and n must both be >= 2".into()));
    }
    if k > n {
        return Err(ShamirError::InvalidParams(format!("k ({}) cannot exceed n ({})", k, n)));
    }
    if n == u8::MAX {
        return Err(ShamirError::InvalidParams("n cannot be 255 (reserved in GF(256))".into()));
    }

    let mut shares: Vec<Share> = (1..=n)
        .map(|i| Share { index: i, data: vec![0u8; secret.len()], threshold: k, total: n })
        .collect();

    let mut rng = rand::thread_rng();

    // Process each byte of the secret independently over GF(256)
    for (byte_idx, &secret_byte) in secret.iter().enumerate() {
        // Build a random polynomial of degree (k-1) with constant term = secret_byte
        // f(x) = secret_byte + a1*x + a2*x^2 + ... + a(k-1)*x^(k-1)
        let mut coeffs = vec![0u8; k as usize];
        coeffs[0] = secret_byte;
        rng.fill_bytes(&mut coeffs[1..]);

        // Evaluate polynomial at each x = share.index
        for share in shares.iter_mut() {
            share.data[byte_idx] = eval_poly(&coeffs, share.index);
        }

        coeffs.zeroize();
    }

    Ok(shares)
}

/// Reconstruct the secret from `k` or more shares.
/// Shares must all have the same `threshold` and `total`.
pub fn reconstruct(shares: &[Share]) -> Result<Vec<u8>, ShamirError> {
    if shares.is_empty() {
        return Err(ShamirError::TooFewShares { need: 2, have: 0 });
    }

    let threshold = shares[0].threshold;
    if shares.len() < threshold as usize {
        return Err(ShamirError::TooFewShares {
            need: threshold,
            have: shares.len(),
        });
    }

    // Use exactly threshold shares (more is fine, but we only need k)
    let active = &shares[..threshold as usize];
    let secret_len = active[0].data.len();

    let mut secret = vec![0u8; secret_len];

    for byte_idx in 0..secret_len {
        let points: Vec<(u8, u8)> = active.iter()
            .map(|s| (s.index, s.data[byte_idx]))
            .collect();
        secret[byte_idx] = lagrange_interpolate_at_zero(&points)?;
    }

    Ok(secret)
}

// ─── GF(256) Arithmetic ───────────────────────────────────────────────────────
// GF(2^8) with irreducible polynomial x^8 + x^4 + x^3 + x + 1 (0x11b)

/// Multiply two elements in GF(256).
fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut result = 0u8;
    while b > 0 {
        if b & 1 != 0 {
            result ^= a;
        }
        let carry = a & 0x80;
        a <<= 1;
        if carry != 0 {
            a ^= 0x1b; // x^8 + x^4 + x^3 + x + 1 (low 8 bits)
        }
        b >>= 1;
    }
    result
}

/// Compute the multiplicative inverse of `a` in GF(256).
/// Uses Fermat's little theorem: a^(256-2) mod p = a^(-1)
fn gf_inv(a: u8) -> u8 {
    if a == 0 { panic!("GF inverse of 0 is undefined"); }
    // a^254 = a^(-1) in GF(2^8)
    let mut result = 1u8;
    let mut base = a;
    let mut exp = 254u8;
    while exp > 0 {
        if exp & 1 != 0 {
            result = gf_mul(result, base);
        }
        base = gf_mul(base, base);
        exp >>= 1;
    }
    result
}

/// Evaluate polynomial with coefficients `coeffs` at point `x` over GF(256).
/// coeffs[0] is the constant term.
fn eval_poly(coeffs: &[u8], x: u8) -> u8 {
    // Horner's method: c[n] + x*(c[n-1] + x*(... + x*c[1] + c[0]))
    let mut result = 0u8;
    for &c in coeffs.iter().rev() {
        result = gf_mul(result, x) ^ c;
    }
    result
}

/// Lagrange interpolation at x=0 over GF(256) to recover the secret byte.
fn lagrange_interpolate_at_zero(points: &[(u8, u8)]) -> Result<u8, ShamirError> {
    let mut secret = 0u8;

    for (i, &(xi, yi)) in points.iter().enumerate() {
        // Compute numerator and denominator for Lagrange basis at x=0
        let mut num = 1u8;
        let mut den = 1u8;

        for (j, &(xj, _)) in points.iter().enumerate() {
            if i == j { continue; }
            // num *= (0 - xj) = xj  (in GF(256), -x = x)
            num = gf_mul(num, xj);
            // den *= (xi - xj)  (in GF(256), subtraction = XOR)
            let diff = xi ^ xj;
            if diff == 0 {
                return Err(ShamirError::InvalidShare(
                    format!("Duplicate share index detected: {}", xi)
                ));
            }
            den = gf_mul(den, diff);
        }

        let basis = gf_mul(num, gf_inv(den));
        secret ^= gf_mul(yi, basis);
    }

    Ok(secret)
}

// ─── Serialization helpers ────────────────────────────────────────────────────

/// Encode a share to a compact hex string for transport/storage.
/// Format: `{index}:{threshold}:{total}:{hex_data}`
pub fn share_to_hex(share: &Share) -> String {
    format!(
        "{}:{}:{}:{}",
        share.index,
        share.threshold,
        share.total,
        hex::encode(&share.data)
    )
}

/// Decode a share from its hex string representation.
pub fn share_from_hex(s: &str) -> Result<Share, ShamirError> {
    let parts: Vec<&str> = s.splitn(4, ':').collect();
    if parts.len() != 4 {
        return Err(ShamirError::InvalidShare("expected format index:threshold:total:hexdata".into()));
    }
    let index     = parts[0].parse::<u8>().map_err(|_| ShamirError::InvalidShare("bad index".into()))?;
    let threshold = parts[1].parse::<u8>().map_err(|_| ShamirError::InvalidShare("bad threshold".into()))?;
    let total     = parts[2].parse::<u8>().map_err(|_| ShamirError::InvalidShare("bad total".into()))?;
    let data      = hex::decode(parts[3]).map_err(|_| ShamirError::InvalidShare("bad hex data".into()))?;

    Ok(Share { index, threshold, total, data })
}

// ─── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    fn random_secret(len: usize) -> Vec<u8> {
        let mut s = vec![0u8; len];
        rand::thread_rng().fill_bytes(&mut s);
        s
    }

    #[test]
    fn split_and_reconstruct_exact_threshold() {
        let secret = b"my-secret-backup-key-32bytes!!!_";
        let shares = split(secret, 3, 5).unwrap();
        assert_eq!(shares.len(), 5);

        let recovered = reconstruct(&shares[..3]).unwrap();
        assert_eq!(recovered, secret);
    }

    #[test]
    fn reconstruct_from_different_k_shares() {
        let secret = random_secret(32);
        let shares = split(&secret, 3, 5).unwrap();

        // Try shares [0,2,4] (indices 1,3,5)
        let picked = vec![shares[0].clone(), shares[2].clone(), shares[4].clone()];
        let recovered = reconstruct(&picked).unwrap();
        assert_eq!(recovered, secret);
    }

    #[test]
    fn fewer_than_threshold_cannot_reconstruct() {
        let secret = b"supersecret";
        let shares = split(secret, 3, 5).unwrap();
        // Only 2 shares — below threshold of 3
        let result = reconstruct(&shares[..2]);
        assert!(result.is_err());
    }

    #[test]
    fn two_of_three_scheme() {
        let secret = random_secret(16);
        let shares = split(&secret, 2, 3).unwrap();
        let recovered = reconstruct(&shares[..2]).unwrap();
        assert_eq!(recovered, secret);
    }

    #[test]
    fn serialise_deserialise_roundtrip() {
        let secret = b"round-trip-key!!";
        let shares = split(secret, 2, 3).unwrap();
        let hex = share_to_hex(&shares[0]);
        let decoded = share_from_hex(&hex).unwrap();
        assert_eq!(decoded.index, shares[0].index);
        assert_eq!(decoded.data, shares[0].data);
    }

    #[test]
    fn gf_mul_identity() {
        // a * 1 = a for all a
        for a in 1u8..=255 {
            assert_eq!(gf_mul(a, 1), a, "gf_mul({}, 1) != {}", a, a);
        }
    }

    #[test]
    fn gf_inv_roundtrip() {
        // a * inv(a) = 1 for all non-zero a
        for a in 1u8..=255 {
            assert_eq!(gf_mul(a, gf_inv(a)), 1, "a * inv(a) != 1 for a={}", a);
        }
    }
}
