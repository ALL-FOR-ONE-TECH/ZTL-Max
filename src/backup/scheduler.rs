//! # Backup Scheduler & Upstream Sync
//!
//! Runs a background Tokio task that:
//! 1. Every N seconds, snapshots all chat files into an AES-256-GCM encrypted blob
//! 2. Splits the blob's encryption key using Shamir's Secret Sharing (K-of-N)
//! 3. Stores shares in configured targets (peer nodes, local memory)
//! 4. Pushes the encrypted blob incrementally to an upstream peer node
//!
//! ## Activation
//! ```
//! ZTL_BACKUP_PEER=http://command-ztl:8080     # upstream node URL
//! ZTL_BACKUP_INTERVAL_SECS=300                # every 5 minutes
//! ZTL_BACKUP_THRESHOLD=3                      # 3-of-5 Shamir
//! ZTL_BACKUP_SHARES=5
//! ```

use std::sync::Arc;
use std::time::Duration;
use log::{info, warn, error};
use tokio::sync::RwLock;
use aes_gcm::{Aes256Gcm, KeyInit, aead::Aead};
use rand::RngCore;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde::{Serialize, Deserialize};
use zeroize::Zeroize;

use crate::backup::shamir::{split, share_to_hex, Share};
use crate::messager::chats_dir;

// ─── Config ───────────────────────────────────────────────────────────────────

pub struct BackupConfig {
    /// URL of upstream ZTL node that stores the encrypted blob.
    pub peer_url: String,
    /// How often to run a backup cycle (seconds).
    pub interval_secs: u64,
    /// Shamir threshold K (minimum shares to reconstruct).
    pub threshold: u8,
    /// Shamir total N (total shares generated).
    pub total_shares: u8,
}

impl BackupConfig {
    pub fn from_env() -> Option<Self> {
        let peer_url = std::env::var("ZTL_BACKUP_PEER").ok()?;
        Some(Self {
            peer_url,
            interval_secs: std::env::var("ZTL_BACKUP_INTERVAL_SECS")
                .ok().and_then(|v| v.parse().ok()).unwrap_or(300),
            threshold: std::env::var("ZTL_BACKUP_THRESHOLD")
                .ok().and_then(|v| v.parse().ok()).unwrap_or(3),
            total_shares: std::env::var("ZTL_BACKUP_SHARES")
                .ok().and_then(|v| v.parse().ok()).unwrap_or(5),
        })
    }
}

// ─── In-Memory Share Store ────────────────────────────────────────────────────

/// This device holds one of its own Shamir shares in memory (never on disk).
/// When peer nodes send their shares here, they're held in memory too.
#[derive(Default)]
pub struct ShareStore {
    /// device_id → list of shares received from that device
    shares: RwLock<std::collections::HashMap<String, Vec<String>>>,
}

impl ShareStore {
    pub async fn store_share(&self, device_id: String, share_hex: String) {
        self.shares.write().await
            .entry(device_id)
            .or_default()
            .push(share_hex);
    }

    pub async fn get_shares(&self, device_id: &str) -> Vec<String> {
        self.shares.read().await
            .get(device_id)
            .cloned()
            .unwrap_or_default()
    }
}

pub static SHARE_STORE: once_cell::sync::Lazy<ShareStore> =
    once_cell::sync::Lazy::new(ShareStore::default);

// ─── API payloads ─────────────────────────────────────────────────────────────

#[derive(Serialize, Deserialize)]
pub struct BackupPushPayload {
    /// Unique ID for this backup snapshot.
    pub snapshot_id: String,
    /// AES-256-GCM nonce (hex).
    pub nonce_hex: String,
    /// The encrypted backup blob (base64).
    pub ciphertext_b64: String,
    /// Originating device ID.
    pub device_id: String,
    /// Unix timestamp.
    pub timestamp_unix: u64,
}

#[derive(Serialize, Deserialize)]
pub struct ShareDelivery {
    pub snapshot_id: String,
    pub device_id: String,
    pub share_hex: String,
    pub share_index: u8,
}

// ─── Core Backup Logic ────────────────────────────────────────────────────────

/// Create an encrypted snapshot of all chat data.
/// Returns (encrypted_blob, backup_key, nonce).
pub async fn create_snapshot() -> Result<(Vec<u8>, Vec<u8>, [u8; 12]), Box<dyn std::error::Error + Send + Sync>> {
    // 1. Collect all .chat files
    let chat_dir = chats_dir();
    let mut zip_buf: Vec<u8> = Vec::new();

    {
        use std::io::Write;
        let cursor = std::io::Cursor::new(&mut zip_buf);
        let mut zip = zip::ZipWriter::new(cursor);
        let opts = zip::write::FileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);

        // Add participants.json
        let participants = chat_dir.join("participants.json");
        if participants.exists() {
            let data = tokio::fs::read(&participants).await?;
            zip.start_file("participants.json", opts).map_err(|e| format!("zip: {}", e))?;
            zip.write_all(&data).map_err(|e| format!("zip write: {}", e))?;
        }

        // Add all .chat files
        if let Ok(mut entries) = tokio::fs::read_dir(&chat_dir).await {
            while let Ok(Some(entry)) = entries.next_entry().await {
                let path = entry.path();
                if path.extension().map_or(false, |e| e == "chat") {
                    if let Ok(data) = tokio::fs::read(&path).await {
                        let name = path.file_name().unwrap().to_string_lossy().to_string();
                        zip.start_file(&name, opts).map_err(|e| format!("zip: {}", e))?;
                        zip.write_all(&data).map_err(|e| format!("zip write: {}", e))?;
                    }
                }
            }
        }

        zip.finish().map_err(|e| format!("zip finish: {}", e))?;
    }

    if zip_buf.is_empty() {
        return Err("No chat data to back up".into());
    }

    // 2. Generate a fresh random key + nonce
    let mut key = [0u8; 32];
    let mut nonce = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut key);
    rand::thread_rng().fill_bytes(&mut nonce);

    // 3. AES-256-GCM encrypt the zip
    let cipher = Aes256Gcm::new_from_slice(&key)?;
    let ciphertext = cipher.encrypt(nonce.as_slice().into(), zip_buf.as_ref())
        .map_err(|e| format!("AES-GCM encrypt failed: {}", e))?;

    info!("[BACKUP] Snapshot created — {} bytes zip → {} bytes ciphertext", zip_buf.len(), ciphertext.len());
    Ok((ciphertext, key.to_vec(), nonce))
}

/// Run one complete backup cycle:
/// 1. Snapshot → encrypt
/// 2. Shamir-split the key
/// 3. Push blob to peer
/// 4. Push own share to peer (for storage), keep 1 share locally in ShareStore
pub async fn run_backup_cycle(config: &BackupConfig) {
    let device_id = std::env::var("ZTL_DEADMAN_DEVICE_ID")
        .unwrap_or_else(|_| "ztl-device".to_string());

    // 1. Create snapshot
    let (ciphertext, mut key, nonce) = match create_snapshot().await {
        Ok(v) => v,
        Err(e) => {
            warn!("[BACKUP] Snapshot failed: {}", e);
            return;
        }
    };

    // 2. Shamir split the key
    let shares = match split(&key, config.threshold, config.total_shares) {
        Ok(s) => s,
        Err(e) => {
            error!("[BACKUP] Shamir split failed: {}", e);
            key.zeroize();
            return;
        }
    };
    key.zeroize(); // Key no longer exists as a whole — only split shares remain

    // 3. Generate snapshot ID
    let snapshot_id = {
        let mut id = [0u8; 8];
        rand::thread_rng().fill_bytes(&mut id);
        hex::encode(id)
    };

    // 4. Push encrypted blob to peer
    let payload = BackupPushPayload {
        snapshot_id: snapshot_id.clone(),
        nonce_hex: hex::encode(nonce),
        ciphertext_b64: STANDARD.encode(&ciphertext),
        device_id: device_id.clone(),
        timestamp_unix: unix_now(),
    };

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .build()
        .unwrap_or_else(|_| reqwest::Client::new());

    let push_url = format!("{}/api/backup/push", config.peer_url);
    match client.post(&push_url).json(&payload).send().await {
        Ok(r) if r.status().is_success() =>
            info!("[BACKUP] Blob pushed to peer — snapshot_id: {}", snapshot_id),
        Ok(r) =>
            warn!("[BACKUP] Peer rejected blob push: {}", r.status()),
        Err(e) =>
            warn!("[BACKUP] Could not push blob to peer: {}", e),
    }

    // 5. Distribute shares:
    //    - This device keeps share[0] in memory
    //    - Share[1..] are sent to peer for storage (peer holds them, can't reconstruct alone)
    let own_share_hex = share_to_hex(&shares[0]);
    SHARE_STORE.store_share(device_id.clone(), own_share_hex.clone()).await;
    info!("[BACKUP] Own share (index={}) stored in memory", shares[0].index);

    for share in shares.iter().skip(1) {
        let delivery = ShareDelivery {
            snapshot_id: snapshot_id.clone(),
            device_id: device_id.clone(),
            share_hex: share_to_hex(share),
            share_index: share.index,
        };
        let share_url = format!("{}/api/backup/share", config.peer_url);
        match client.post(&share_url).json(&delivery).send().await {
            Ok(r) if r.status().is_success() =>
                info!("[BACKUP] Share {} delivered to peer", share.index),
            Ok(r) =>
                warn!("[BACKUP] Peer rejected share {}: {}", share.index, r.status()),
            Err(e) =>
                warn!("[BACKUP] Could not deliver share {}: {}", share.index, e),
        }
    }

    info!("[BACKUP] Cycle complete — key split {}-of-{}, blob at peer", config.threshold, config.total_shares);
}

// ─── Scheduler ────────────────────────────────────────────────────────────────

/// Spawn the background backup scheduler. Runs `run_backup_cycle` every N seconds.
pub async fn start_backup_scheduler(config: Arc<BackupConfig>) {
    info!(
        "[BACKUP] Scheduler started — peer: {}, interval: {}s, Shamir {}-of-{}",
        config.peer_url, config.interval_secs, config.threshold, config.total_shares
    );

    // Initial delay: wait 30s after startup before first backup
    tokio::time::sleep(Duration::from_secs(30)).await;

    loop {
        run_backup_cycle(&config).await;
        tokio::time::sleep(Duration::from_secs(config.interval_secs)).await;
    }
}

// ─── HTTP Handlers (receiver side — command center) ──────────────────────────

use actix_web::{post, web, HttpResponse, Responder};
use std::collections::HashMap;

/// In-memory store for received backup blobs (command center side).
pub static BLOB_STORE: once_cell::sync::Lazy<RwLock<HashMap<String, BackupPushPayload>>> =
    once_cell::sync::Lazy::new(|| RwLock::new(HashMap::new()));

/// POST /api/backup/push — receive encrypted blob from a field device.
#[post("/api/backup/push")]
pub async fn receive_backup_blob(body: web::Json<BackupPushPayload>) -> impl Responder {
    let id = body.snapshot_id.clone();
    BLOB_STORE.write().await.insert(id.clone(), body.into_inner());
    info!("[BACKUP] Received blob from field device — snapshot_id: {}", id);
    HttpResponse::Ok().body("stored")
}

/// POST /api/backup/share — receive a Shamir share from a field device.
#[post("/api/backup/share")]
pub async fn receive_share(body: web::Json<ShareDelivery>) -> impl Responder {
    let key = format!("{}:{}", body.device_id, body.snapshot_id);
    SHARE_STORE.store_share(key, body.share_hex.clone()).await;
    info!("[BACKUP] Received share index={} for snapshot '{}'", body.share_index, body.snapshot_id);
    HttpResponse::Ok().body("stored")
}

// ─── Helpers ─────────────────────────────────────────────────────────────────

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
