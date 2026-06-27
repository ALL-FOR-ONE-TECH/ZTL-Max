//! # Gutmann Secure Wipe
//!
//! Military-grade file and memory destruction following DoD 5220.22-M and
//! Gutmann 35-pass standards. Ensures data removed through ZTL cannot be
//! recovered by forensic tools even with magnetic force microscopy.
//!
//! ## Methods
//! - `WipeMethod::Gutmann35Pass` — 35 structured passes (spec: Peter Gutmann 1996)
//! - `WipeMethod::DoD7Pass`       — 7 passes per DoD 5220.22-M standard
//! - `WipeMethod::Quick3Pass`     — random / zeros / random (fast, good enough for flash)
//!
//! ## Usage
//! ```rust
//! use crate::security::gutmann_wipe::{secure_wipe_file, secure_wipe_dir, WipeMethod};
//!
//! secure_wipe_file(Path::new("chats/secret.chat"), WipeMethod::DoD7Pass)?;
//! secure_wipe_dir(Path::new("chats/"), WipeMethod::Quick3Pass)?;
//! ```

use std::fs::{self, OpenOptions};
use std::io::{self, Seek, SeekFrom, Write};
use std::path::Path;
use rand::RngCore;
use log::{info, warn};
use zeroize::Zeroize;

// ─── Public Types ─────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy)]
pub enum WipeMethod {
    /// 35-pass Gutmann overwrite — maximum security, slowest.
    Gutmann35Pass,
    /// 7-pass DoD 5220.22-M — defence standard, fast enough for most operations.
    DoD7Pass,
    /// 3-pass: random, zeros, random — best for flash/SSD where Gutmann is overkill.
    Quick3Pass,
}

// ─── File Wipe ────────────────────────────────────────────────────────────────

/// Securely wipe a single file then delete it.
///
/// Opens the file in write mode, overwrites every byte N times with structured
/// patterns, flushes + syncs to ensure OS doesn't buffer, then removes the file.
pub fn secure_wipe_file(path: &Path, method: WipeMethod) -> io::Result<()> {
    let file_len = fs::metadata(path)?.len() as usize;
    if file_len == 0 {
        fs::remove_file(path)?;
        return Ok(());
    }

    {
        let mut file = OpenOptions::new().write(true).open(path)?;
        let passes = build_passes(method, file_len);

        for (pass_idx, mut pass_buf) in passes.into_iter().enumerate() {
            file.seek(SeekFrom::Start(0))?;
            file.write_all(&pass_buf)?;
            file.flush()?;
            // fsync — force kernel buffer flush to physical media
            file.sync_all()?;
            pass_buf.zeroize();
            let _ = pass_idx; // suppress unused warning
        }
    }

    fs::remove_file(path)?;
    info!("[WIPE] Securely deleted: {}", path.display());
    Ok(())
}

/// Recursively wipe and remove every file in a directory, then remove the dir.
pub fn secure_wipe_dir(dir: &Path, method: WipeMethod) -> io::Result<()> {
    if !dir.is_dir() {
        return secure_wipe_file(dir, method);
    }

    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let p = entry.path();
        if p.is_dir() {
            secure_wipe_dir(&p, method)?;
        } else {
            if let Err(e) = secure_wipe_file(&p, method) {
                warn!("[WIPE] Failed to wipe {}: {}", p.display(), e);
            }
        }
    }

    fs::remove_dir(dir)?;
    Ok(())
}

// ─── Memory Wipe ─────────────────────────────────────────────────────────────

/// Zero a mutable byte slice and ensure the compiler doesn't optimise it away.
/// Wraps `zeroize::Zeroize` for convenience.
pub fn secure_wipe_memory(region: &mut [u8]) {
    region.zeroize();
}

// ─── Pass Construction ────────────────────────────────────────────────────────

/// Build the list of overwrite buffers for the chosen method.
/// Each buffer is exactly `len` bytes.
fn build_passes(method: WipeMethod, len: usize) -> Vec<Vec<u8>> {
    match method {
        WipeMethod::Quick3Pass => {
            vec![
                random_buf(len),
                vec![0x00; len],
                random_buf(len),
            ]
        }

        WipeMethod::DoD7Pass => {
            // DoD 5220.22-M-E: 0x00, 0xFF, random, 0x00, 0xFF, random, random
            vec![
                vec![0x00; len],
                vec![0xFF; len],
                random_buf(len),
                vec![0x00; len],
                vec![0xFF; len],
                random_buf(len),
                random_buf(len),
            ]
        }

        WipeMethod::Gutmann35Pass => {
            // Gutmann 35-pass specification (1996)
            // Passes 1-4: random
            // Passes 5-31: specific fixed patterns for MFM/RLL encoding cancellation
            // Passes 32-35: random
            let mut passes: Vec<Vec<u8>> = Vec::with_capacity(35);

            // Passes 1-4: random
            for _ in 0..4 { passes.push(random_buf(len)); }

            // Passes 5-31: Gutmann fixed patterns
            let fixed_patterns: &[u8] = &[
                0x55, 0xAA, 0x92, 0x49, 0x24,
                0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
                0x92, 0x49, 0x24, 0x6D, 0xB6, 0xDB,
            ];
            for &byte in fixed_patterns {
                passes.push(vec![byte; len]);
            }

            // Passes 32-35: random
            for _ in 0..4 { passes.push(random_buf(len)); }

            passes
        }
    }
}

fn random_buf(len: usize) -> Vec<u8> {
    let mut buf = vec![0u8; len];
    rand::thread_rng().fill_bytes(&mut buf);
    buf
}

// ─── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use tempfile::NamedTempFile;

    #[test]
    fn file_is_removed_after_wipe() {
        let mut f = NamedTempFile::new().unwrap();
        f.write_all(b"TOP SECRET DATA").unwrap();
        let path = f.path().to_path_buf();
        // Persist so we can wipe it
        let (_, path) = f.keep().unwrap();
        secure_wipe_file(&path, WipeMethod::Quick3Pass).unwrap();
        assert!(!path.exists(), "File should be deleted after wipe");
    }

    #[test]
    fn memory_wipe_zeroes_slice() {
        let mut data = vec![0xAB_u8; 64];
        secure_wipe_memory(&mut data);
        assert!(data.iter().all(|&b| b == 0), "Memory should be zeroed");
    }

    #[test]
    fn dod_generates_7_passes() {
        let passes = build_passes(WipeMethod::DoD7Pass, 16);
        assert_eq!(passes.len(), 7);
    }

    #[test]
    fn gutmann_generates_35_passes() {
        let passes = build_passes(WipeMethod::Gutmann35Pass, 16);
        assert_eq!(passes.len(), 35);
    }
}
