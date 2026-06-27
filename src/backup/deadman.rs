//! # Dead Man's Switch
//!
//! The device sends a heartbeat to a configured peer every N seconds.
//! If the heartbeat stops for `timeout_secs`, the peer auto-releases the last
//! backup to a pre-configured handler endpoint.
//!
//! This is the "operative went dark" protocol: if a field device stops checking
//! in, command knows something is wrong AND gets the last intelligence snapshot.
//!
//! ## Activation
//! Set environment variables:
//! ```
//! ZTL_DEADMAN_PEER=http://command-center:8080      # peer that monitors this device
//! ZTL_DEADMAN_TIMEOUT_SECS=1800                    # 30 min default
//! ZTL_DEADMAN_DEVICE_ID=alpha-post-1               # unique ID for this node
//! ```

use std::time::{Duration, Instant};
use std::sync::Arc;
use tokio::sync::RwLock;
use log::{info, warn, error};
use serde::{Serialize, Deserialize};
use rand::RngCore;

// ─── Types ────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Heartbeat {
    pub device_id: String,
    pub timestamp_unix: u64,
    pub status: DeviceStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum DeviceStatus {
    Online,
    Degraded,  // Online but some subsystem failed
    Shutdown,  // Intentional clean shutdown (not an alarm)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeadManAlert {
    pub device_id: String,
    pub last_seen_unix: u64,
    pub silence_duration_secs: u64,
    pub backup_payload: Option<String>, // base64-encoded encrypted backup if available
}

// ─── Config ───────────────────────────────────────────────────────────────────

pub struct DeadManConfig {
    /// This device's unique identifier.
    pub device_id: String,
    /// Peer URL that monitors this device (receives heartbeats).
    pub peer_url: String,
    /// How often to send heartbeats (seconds).
    pub heartbeat_interval_secs: u64,
    /// How long the peer waits before raising an alert (seconds).
    pub silence_timeout_secs: u64,
}

impl DeadManConfig {
    pub fn from_env() -> Option<Self> {
        let peer_url = std::env::var("ZTL_DEADMAN_PEER").ok()?;
        let device_id = std::env::var("ZTL_DEADMAN_DEVICE_ID")
            .unwrap_or_else(|_| format!("ztl-{}", random_id()));
        let timeout = std::env::var("ZTL_DEADMAN_TIMEOUT_SECS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(1800u64); // 30 minutes default
        let interval = std::env::var("ZTL_DEADMAN_INTERVAL_SECS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(300u64); // 5 minutes default

        Some(Self {
            device_id,
            peer_url,
            heartbeat_interval_secs: interval,
            silence_timeout_secs: timeout,
        })
    }
}

// ─── Sender Side (this device) ────────────────────────────────────────────────

/// Spawn the heartbeat sender loop. Runs forever, sending a POST every N seconds.
/// Call this from `main.rs` if `DeadManConfig::from_env()` returns `Some`.
pub async fn start_heartbeat_sender(config: Arc<DeadManConfig>) {
    info!(
        "[DEADMAN] Heartbeat sender starting — peer: {}, interval: {}s",
        config.peer_url, config.heartbeat_interval_secs
    );

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap_or_else(|_| reqwest::Client::new());

    loop {
        let hb = Heartbeat {
            device_id: config.device_id.clone(),
            timestamp_unix: unix_now(),
            status: DeviceStatus::Online,
        };

        let url = format!("{}/api/deadman/heartbeat", config.peer_url);
        match client.post(&url).json(&hb).send().await {
            Ok(resp) if resp.status().is_success() => {
                info!("[DEADMAN] Heartbeat sent to {} — OK", config.peer_url);
            }
            Ok(resp) => {
                warn!("[DEADMAN] Heartbeat rejected by peer: {}", resp.status());
            }
            Err(e) => {
                warn!("[DEADMAN] Could not reach peer {}: {}", config.peer_url, e);
            }
        }

        tokio::time::sleep(Duration::from_secs(config.heartbeat_interval_secs)).await;
    }
}

/// Send a clean shutdown heartbeat so the peer knows this is intentional.
pub async fn send_shutdown_heartbeat(config: &DeadManConfig) {
    let client = reqwest::Client::new();
    let hb = Heartbeat {
        device_id: config.device_id.clone(),
        timestamp_unix: unix_now(),
        status: DeviceStatus::Shutdown,
    };
    let url = format!("{}/api/deadman/heartbeat", config.peer_url);
    let _ = client.post(&url).json(&hb).send().await;
    info!("[DEADMAN] Clean shutdown heartbeat sent");
}

// ─── Receiver Side (peer / command center) ───────────────────────────────────

/// State tracked for each monitored device.
#[derive(Clone)]
pub struct MonitoredDevice {
    pub device_id: String,
    pub last_seen: Arc<RwLock<Instant>>,
    pub last_heartbeat: Arc<RwLock<Heartbeat>>,
    pub timeout_secs: u64,
    pub alert_endpoint: String,   // Where to POST the DeadManAlert
}

/// Registry of all devices this node is monitoring.
pub struct DeadManMonitor {
    devices: Arc<RwLock<Vec<MonitoredDevice>>>,
}

impl DeadManMonitor {
    pub fn new() -> Self {
        Self { devices: Arc::new(RwLock::new(Vec::new())) }
    }

    /// Register a new device to monitor.
    pub async fn register(&self, device_id: String, timeout_secs: u64, alert_endpoint: String) {
        let device = MonitoredDevice {
            device_id: device_id.clone(),
            last_seen: Arc::new(RwLock::new(Instant::now())),
            last_heartbeat: Arc::new(RwLock::new(Heartbeat {
                device_id: device_id.clone(),
                timestamp_unix: unix_now(),
                status: DeviceStatus::Online,
            })),
            timeout_secs,
            alert_endpoint,
        };
        self.devices.write().await.push(device);
        info!("[DEADMAN] Now monitoring device '{}' (timeout: {}s)", device_id, timeout_secs);
    }

    /// Update the last-seen time for a device (called on heartbeat receipt).
    pub async fn record_heartbeat(&self, hb: &Heartbeat) {
        let devices = self.devices.read().await;
        for d in devices.iter() {
            if d.device_id == hb.device_id {
                *d.last_seen.write().await = Instant::now();
                *d.last_heartbeat.write().await = hb.clone();
                info!("[DEADMAN] Heartbeat received from '{}' (status: {:?})", hb.device_id, hb.status);
                return;
            }
        }
        warn!("[DEADMAN] Heartbeat from unknown device '{}'", hb.device_id);
    }

    /// Spawn the monitoring loop. Checks all devices every 60 seconds.
    pub async fn start_monitoring_loop(self: Arc<Self>) {
        info!("[DEADMAN] Monitoring loop started");
        loop {
            tokio::time::sleep(Duration::from_secs(60)).await;
            self.check_all().await;
        }
    }

    async fn check_all(&self) {
        let devices = self.devices.read().await.clone();
        let client = reqwest::Client::new();

        for device in &devices {
            let elapsed = device.last_seen.read().await.elapsed().as_secs();
            if elapsed > device.timeout_secs {
                warn!(
                    "[DEADMAN] ⚠️  Device '{}' has been silent for {}s (timeout: {}s) — triggering alert!",
                    device.device_id, elapsed, device.timeout_secs
                );

                let alert = DeadManAlert {
                    device_id: device.device_id.clone(),
                    last_seen_unix: unix_now() - elapsed,
                    silence_duration_secs: elapsed,
                    backup_payload: None, // Backup payload injected by backup module
                };

                match client.post(&device.alert_endpoint).json(&alert).send().await {
                    Ok(r) if r.status().is_success() => {
                        info!("[DEADMAN] Alert delivered for '{}' to {}", device.device_id, device.alert_endpoint);
                    }
                    Ok(r) => {
                        error!("[DEADMAN] Alert endpoint rejected: {}", r.status());
                    }
                    Err(e) => {
                        error!("[DEADMAN] Could not deliver alert for '{}': {}", device.device_id, e);
                    }
                }
            }
        }
    }
}

// ─── HTTP Handlers (for the receiver side) ───────────────────────────────────

use actix_web::{post, web, HttpResponse, Responder};
use once_cell::sync::Lazy;

/// Global monitor instance — used by HTTP handler.
pub static MONITOR: Lazy<Arc<DeadManMonitor>> = Lazy::new(|| Arc::new(DeadManMonitor::new()));

/// Actix handler: POST /api/deadman/heartbeat
/// Peer devices POST here to update their last-seen timestamp.
#[post("/api/deadman/heartbeat")]
pub async fn heartbeat_handler(body: web::Json<Heartbeat>) -> impl Responder {
    MONITOR.record_heartbeat(&body).await;
    HttpResponse::Ok().body("ack")
}

// ─── Helpers ─────────────────────────────────────────────────────────────────

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn random_id() -> String {
    let mut b = [0u8; 4];
    rand::thread_rng().fill_bytes(&mut b);
    hex::encode(b)
}
