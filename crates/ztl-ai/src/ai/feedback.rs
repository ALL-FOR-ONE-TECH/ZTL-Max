//! Online learning from execution outcomes.
//!
//! When a module succeeds or gets detected, the outcome is recorded here.
//! On the next run, these outcomes adjust the GBDT raw scores (Bayesian update).
//!
//! Storage: tiny AES-256-GCM encrypted binary file on disk.
//! Format: bincode-serialized Vec<OutcomeRecord>
//! Size: ~69 bytes per record → 1000 records = ~67KB

use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use aes_gcm::{Aes256Gcm, Key, Nonce, aead::{Aead, KeyInit}};

// ─────────────────────────────────────────────────────────────────────────────

/// What happened when a module ran
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum Outcome {
    /// Module ran — no EDR response observed
    Success  = 0,
    /// EDR caught it — agent detected/quarantined
    Detected = 1,
    /// Module timed out (≥30s, suggests EDR blocking)
    Timeout  = 2,
    /// Runtime error (module itself failed, not EDR-related)
    Error    = 3,
}

impl Outcome {
    pub fn is_failure(&self) -> bool {
        matches!(self, Self::Detected | Self::Timeout)
    }
}

/// A single execution outcome record
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutcomeRecord {
    /// Hash of EnvironmentFeatures (no raw features stored)
    pub env_fingerprint: u64,
    /// Which module/persistence method ran (module_id as u8)
    pub module_id: u8,
    /// Module type: 0=evasion, 1=persistence, 2=other
    pub module_type: u8,
    /// EDR vendor present (from EnvironmentFeatures.edr_vendor)
    pub edr_vendor: u8,
    /// OS type (from EnvironmentFeatures.os_type)
    pub os_type: u8,
    /// What happened
    pub outcome: Outcome,
    /// Unix timestamp (day granularity — not second, for privacy)
    pub day_timestamp: u32,
}

impl OutcomeRecord {
    pub fn new(
        env_fp: u64,
        module_id: u8,
        module_type: u8,
        edr_vendor: u8,
        os_type: u8,
        outcome: Outcome,
    ) -> Self {
        let day = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| (d.as_secs() / 86400) as u32)
            .unwrap_or(0);
        Self { env_fingerprint: env_fp, module_id, module_type, edr_vendor, os_type, outcome, day_timestamp: day }
    }
}

// ─────────────────────────────────────────────────────────────────────────────

/// Persistent outcome store — learns from past decisions
pub struct OutcomeStore {
    records: Vec<OutcomeRecord>,
    store_path: PathBuf,
    key: [u8; 32],
}

impl OutcomeStore {
    /// Initialize. Key should be derived from license ID (constant per installation).
    pub fn open(key: [u8; 32]) -> Self {
        let path = outcome_store_path();
        let records = load_records(&path, &key).unwrap_or_default();
        log::debug!("[feedback] loaded {} outcome records", records.len());
        Self { records, store_path: path, key }
    }

    /// Record a new outcome and persist to disk.
    pub fn record(&mut self, record: OutcomeRecord) {
        self.records.push(record);
        // Prune to 2000 most recent records to bound size
        if self.records.len() > 2000 {
            let drain_count = self.records.len() - 2000;
            self.records.drain(..drain_count);
        }
        let _ = save_records(&self.store_path, &self.key, &self.records);
    }

    /// Compute success rate for a (module_id, edr_vendor) pair.
    /// Returns 0.5 (neutral) if no history.
    pub fn success_rate(&self, module_id: u8, edr_vendor: u8) -> f32 {
        let relevant: Vec<_> = self.records.iter()
            .filter(|r| r.module_id == module_id && r.edr_vendor == edr_vendor)
            .collect();

        if relevant.is_empty() { return 0.5; }

        let successes = relevant.iter().filter(|r| r.outcome == Outcome::Success).count();
        successes as f32 / relevant.len() as f32
    }

    /// Adjust a raw GBDT detection-probability score using historical success rate.
    ///
    /// Formula: adjusted = raw_prob * (1.0 - sr_adjustment)
    /// where sr_adjustment = success_rate - 0.5 (range: -0.5 to +0.5)
    ///
    /// If module always succeeds (sr=1.0): adjustment lowers P(detect) → favoured
    /// If module always detected (sr=0.0): adjustment raises P(detect) → avoided
    pub fn adjust_score(&self, raw_prob: f32, module_id: u8, edr_vendor: u8) -> f32 {
        let sr = self.success_rate(module_id, edr_vendor);
        let adjustment = (sr - 0.5) * 0.4; // scale: max ±0.2 shift
        (raw_prob - adjustment).clamp(0.01, 0.99)
    }

    /// Summary for telemetry (NO raw records exposed — only aggregated stats)
    pub fn telemetry_summary(&self) -> TelemetrySummary {
        let total = self.records.len();
        let successes = self.records.iter().filter(|r| r.outcome == Outcome::Success).count();
        TelemetrySummary {
            total_executions: total as u32,
            success_count: successes as u32,
            failure_count: (total - successes) as u32,
        }
    }
}

/// Aggregate stats for telemetry — no individual records exposed
#[derive(Debug, Serialize, Deserialize)]
pub struct TelemetrySummary {
    pub total_executions: u32,
    pub success_count:    u32,
    pub failure_count:    u32,
}

// ── Storage helpers ───────────────────────────────────────────────────────────

fn outcome_store_path() -> PathBuf {
    // Store in OS temp dir under a benign-looking name
    #[cfg(target_os = "windows")]
    { std::env::temp_dir().join("msupd_cache.dat") }
    #[cfg(target_os = "linux")]
    { std::path::Path::new("/tmp/.gvfs_meta").to_owned() }
    #[cfg(target_os = "macos")]
    { std::env::temp_dir().join(".mdwrite_cache") }
}

fn load_records(path: &PathBuf, key: &[u8; 32]) -> Option<Vec<OutcomeRecord>> {
    let cipher_data = std::fs::read(path).ok()?;
    if cipher_data.len() < 12 { return None; }
    let nonce_bytes = &cipher_data[..12];
    let ciphertext  = &cipher_data[12..];

    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key));
    let nonce  = Nonce::from_slice(nonce_bytes);
    let plain  = cipher.decrypt(nonce, ciphertext).ok()?;

    bincode::deserialize(&plain).ok()
}

fn save_records(path: &PathBuf, key: &[u8; 32], records: &[OutcomeRecord]) -> Option<()> {
    use rand::RngCore;
    let plain = bincode::serialize(records).ok()?;
    let mut nonce_bytes = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);

    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key));
    let nonce  = Nonce::from_slice(&nonce_bytes);
    let mut ciphertext = cipher.encrypt(nonce, plain.as_slice()).ok()?;

    let mut out = nonce_bytes.to_vec();
    out.append(&mut ciphertext);
    std::fs::write(path, out).ok()
}
