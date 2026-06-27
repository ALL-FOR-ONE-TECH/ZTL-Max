//! # Backup Module
//!
//! Resilient, sovereign data survivability for ZTL:
//!
//! - [`shamir`] — Shamir's Secret Sharing over GF(256). Splits encryption keys so no
//!   single entity holds enough to decrypt.
//! - [`scheduler`] — Background backup loop: snapshot → encrypt → Shamir-split key →
//!   push blob to peer → distribute shares.
//! - [`deadman`] — Dead man's switch: heartbeat sender + receiver. Raises alert and
//!   releases backup when a field device goes silent.
//!
//! ## Quick Start
//!
//! Set environment variables and ZTL handles the rest:
//! ```sh
//! ZTL_BACKUP_PEER=http://command:8080   # upstream node
//! ZTL_BACKUP_INTERVAL_SECS=300          # every 5 minutes
//! ZTL_BACKUP_THRESHOLD=3                # need 3-of-5 shares to decrypt
//! ZTL_BACKUP_SHARES=5
//!
//! ZTL_DEADMAN_PEER=http://command:8080  # same or different peer
//! ZTL_DEADMAN_TIMEOUT_SECS=1800         # alert if silent for 30min
//! ZTL_DEADMAN_DEVICE_ID=alpha-post-1
//! ```

pub mod shamir;
pub mod scheduler;
pub mod deadman;

pub use scheduler::{BackupConfig, start_backup_scheduler, receive_backup_blob, receive_share};
pub use deadman::{DeadManConfig, start_heartbeat_sender, heartbeat_handler, MONITOR};
