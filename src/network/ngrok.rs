//! # Ngrok Integration — Direct SDK Tunnel (no ngrok.exe needed)
//!
//! Uses the ngrok Rust SDK crate (pinned in Cargo.toml) to open an HTTPS
//! tunnel directly in-process. Auth token is read from the `na=` field in
//! secrets.conf (compile-time encrypted, decrypted at runtime via Config).
//!
//! No binary install required — the SDK speaks the ngrok protocol natively.

use ngrok::prelude::*;
use log::{info, warn, error, debug};
use std::sync::atomic::{AtomicBool, Ordering};

/// Guard: only one ngrok tunnel allowed at a time (free plan limit).
/// Set to true once a tunnel is live; retry calls return immediately.
static TUNNEL_ACTIVE: AtomicBool = AtomicBool::new(false);

/// Open an ngrok HTTPS tunnel to `port` using the SDK.
///
/// Returns the public HTTPS URL on success (e.g. `https://xxxx.ngrok-free.app`),
/// or an empty string on failure.
pub async fn setup_ngrok_tunnel(port: u16) -> String {
    // Guard: ngrok free plan allows only ONE active tunnel.
    // The retry loop in TunnelManager calls us again ~3s after boot — block that.
    if TUNNEL_ACTIVE.load(Ordering::Relaxed) {
        warn!("[ngrok] Tunnel already active — skipping duplicate open");
        return String::new();
    }

    // Decode the auth token — compiled in from secrets.conf `na=` field
    let auth_token = crate::core::config::global_config().na.clone();

    if auth_token.is_empty() {
        error!("[ngrok] Auth token missing — add na=<token> to secrets.conf");
        return String::new();
    }

    info!("[ngrok] Connecting to ngrok service (SDK, no binary needed)...");

    // Build session
    let session = match ngrok::Session::builder()
        .authtoken(&auth_token)
        .connect()
        .await
    {
        Ok(s) => {
            info!("[ngrok] Session established");
            s
        }
        Err(e) => {
            error!("[ngrok] Session failed: {}", e);
            return String::new();
        }
    };

    // Build the HTTP tunnel — builder methods take &mut self, so use a mut binding
    let local_url_str = format!("http://localhost:{}", port);
    debug!("[ngrok] Forwarding to {}", local_url_str);

    let to_url = match local_url_str.parse::<url::Url>() {
        Ok(u) => u,
        Err(e) => {
            error!("[ngrok] Failed to parse local URL: {}", e);
            return String::new();
        }
    };

    let mut builder = session.http_endpoint();
    builder
        .request_header("ngrok-skip-browser-warning", "true")
        .metadata("ztl-agent");

    // listen_and_forward(&self) returns Forwarder<HttpTunnel>
    // Forwarder<T: EndpointInfo> exposes .url() -> &str
    let forwarder = match builder.listen_and_forward(to_url).await {
        Ok(f) => f,
        Err(e) => {
            error!("[ngrok] Tunnel open failed: {}", e);
            return String::new();
        }
    };

    let url = forwarder.url().to_string();
    info!("[ngrok] ✓ Tunnel active: {}", url);

    // Mark tunnel as active — prevents the retry loop from opening a second one
    TUNNEL_ACTIVE.store(true, Ordering::Relaxed);

    // ── Telegram notification ────────────────────────────────────────────
    // Send the public URL to the operator's Telegram chat immediately
    let notify_url = url.clone();
    tokio::spawn(async move {
        use crate::integrations::notification::{TelegramNotifier, NotificationSystem};
        let msg = format!("🟢 ZTL Online\n🔗 {}", notify_url);
        let notifier = TelegramNotifier;
        match notifier.send_notification(&msg).await {
            Ok(_)  => info!("[ngrok] ✓ Telegram notified with tunnel URL"),
            Err(e) => error!("[ngrok] Telegram notification failed: {}", e),
        }
    });

    // Keep forwarder alive in background — dropping it closes the tunnel.
    // The Forwarder already drives its own forwarding loop internally via JoinHandle.
    tokio::spawn(async move {
        let _keep_alive = forwarder;
        // Park forever so _keep_alive is never dropped
        std::future::pending::<()>().await;
    });

    url
}
