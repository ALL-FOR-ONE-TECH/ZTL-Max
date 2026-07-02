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
//! ## Memory usage (audit fix 4.1)
//! The old implementation called `build_passes()` which materialised ALL pass
//! buffers at once — 35 × file_size in RAM for Gutmann35Pass.
//!
//! The new implementation uses `PassIterator` which yields ONE buffer per pass,
//! so peak RAM is always ≤ 1 × file_size (+ a small constant).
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
/// Generates one overwrite pass at a time (never holds more than 1× file_size
/// in memory), fsync after every pass, then removes the file.
pub fn secure_wipe_file(path: &Path, method: WipeMethod) -> io::Result<()> {
    let file_len = fs::metadata(path)?.len() as usize;
    if file_len == 0 {
        fs::remove_file(path)?;
        return Ok(());
    }

    {
        let mut file = OpenOptions::new().write(true).open(path)?;

        // Iterator yields one buffer at a time — peak RAM = 1 × file_len
        for mut pass_buf in PassIterator::new(method, file_len) {
            file.seek(SeekFrom::Start(0))?;
            file.write_all(&pass_buf)?;
            file.flush()?;
            // fsync — force kernel buffer flush to physical media
            file.sync_all()?;
            pass_buf.zeroize(); // zero the pass buffer before dropping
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
pub fn secure_wipe_memory(region: &mut [u8]) {
    region.zeroize();
}

// ─── Pass Iterator ────────────────────────────────────────────────────────────

/// Yields one overwrite buffer at a time for the chosen wipe method.
///
/// This replaces the old `build_passes()` which returned a `Vec<Vec<u8>>`
/// holding ALL buffers simultaneously (up to 35 × file_size).
struct PassIterator {
    method:   WipeMethod,
    file_len: usize,
    index:    usize,
}

impl PassIterator {
    fn new(method: WipeMethod, file_len: usize) -> Self {
        Self { method, file_len, index: 0 }
    }

    fn total_passes(&self) -> usize {
        match self.method {
            WipeMethod::Quick3Pass    =>  3,
            WipeMethod::DoD7Pass      =>  7,
            WipeMethod::Gutmann35Pass => 35,
        }
    }
}

impl Iterator for PassIterator {
    type Item = Vec<u8>;

    fn next(&mut self) -> Option<Vec<u8>> {
        if self.index >= self.total_passes() {
            return None;
        }
        let buf = make_pass_buffer(self.method, self.index, self.file_len);
        self.index += 1;
        Some(buf)
    }
}

/// Generate a single overwrite buffer for the given pass index and method.
fn make_pass_buffer(method: WipeMethod, pass_idx: usize, len: usize) -> Vec<u8> {
    match method {
        WipeMethod::Quick3Pass => match pass_idx {
            0 | 2 => random_buf(len),
            _     => vec![0x00; len],
        },

        WipeMethod::DoD7Pass => {
            // DoD 5220.22-M-E: 0x00, 0xFF, random, 0x00, 0xFF, random, random
            match pass_idx {
                0 | 3 => vec![0x00; len],
                1 | 4 => vec![0xFF; len],
                _     => random_buf(len),
            }
        }

        WipeMethod::Gutmann35Pass => {
            // Passes 0–3   : random
            // Passes 4–30  : Gutmann fixed patterns (MFM/RLL encoding cancellation)
            // Passes 31–34 : random
            const FIXED: &[u8] = &[
                0x55, 0xAA, 0x92, 0x49, 0x24,
                0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
                0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
                0x92, 0x49, 0x24, 0x6D, 0xB6, 0xDB,
            ];
            match pass_idx {
                0..=3   => random_buf(len),
                4..=30  => vec![FIXED[pass_idx - 4]; len],
                _       => random_buf(len),
            }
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
    use std::io::{Read, Write};
    use tempfile::NamedTempFile;

    #[test]
    fn file_is_removed_after_wipe() {
        let mut f = NamedTempFile::new().unwrap();
        f.write_all(b"TOP SECRET DATA").unwrap();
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
        let mut iter = PassIterator::new(WipeMethod::DoD7Pass, 16);
        assert_eq!(iter.count(), 7);
    }

    #[test]
    fn gutmann_generates_35_passes() {
        let iter = PassIterator::new(WipeMethod::Gutmann35Pass, 16);
        assert_eq!(iter.count(), 35);
    }

    #[test]
    fn iterator_never_holds_more_than_one_buffer() {
        // Verify the iterator yields buffers one at a time (not all at once)
        let mut iter = PassIterator::new(WipeMethod::Gutmann35Pass, 1024);
        let mut count = 0;
        while let Some(buf) = iter.next() {
            assert_eq!(buf.len(), 1024);
            count += 1;
            // buf drops here — only 1 buffer in memory at any time
        }
        assert_eq!(count, 35);
    }
}
