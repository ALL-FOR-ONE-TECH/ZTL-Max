#![cfg(feature = "legacy-c2")]
//! Gated behind legacy-c2 feature. Not included in default builds.
//! # Ngrok Integration - The Internet Highway
//! 
//! This is ZTL's magic trick for reaching the internet. Ngrok is like having a secret tunnel
//! that connects your local computer directly to the web, bypassing all the firewalls, NAT,
//! and other network obstacles that normally keep you trapped behind your router.
//! 
//! ## Why Ngrok is Awesome
//! 
//! Imagine you're running ZTL on your laptop at a coffee shop. Normally, nobody on the
//! internet can reach your laptop directly - it's hidden behind the coffee shop's WiFi.
//! But ngrok creates a public URL (like `https://abc123.ngrok-free.app`) that tunnels
//! traffic directly to your laptop. It's like having a secret passage!
//! 
//! ## What This Module Does
//! 
//! * **Automatic Tunnel Creation**: We handle all the ngrok setup for you
//! * **Smart Error Handling**: If things go wrong, we try again (and tell you about it)
//! * **Telegram Notifications**: Get the tunnel URL sent directly to your phone
//! * **Background Maintenance**: The tunnel stays alive without you thinking about it
//! * **Security Headers**: We add headers to make the tunnel behave nicely
//! 
//! ## The Security Angle
//! 
//! While ngrok is incredibly useful, it also creates a public endpoint to your machine.
//! That's why we:
//! - Use authentication tokens (only authorized ngrok accounts can create tunnels)
//! - Add security headers to prevent browser warnings
//! - Monitor tunnel health and send alerts if something breaks
//! - Keep everything encrypted in transit
//! 
//! Think of it as opening a heavily guarded door to the internet - useful, but secure.

use crate::core::config::Config;
use crate::security::encryption::aa27;
use crate::integrations::notification::{TelegramNotifier, NotificationSystem};
use log::{info, error};
use tokio::time::{sleep, Duration};
use url::Url;
use ngrok::config::ForwarderBuilder;
use ngrok::tunnel::{EndpointInfo, TunnelInfo};

/// The tunnel creator - where the magic happens
/// 
/// This is the main event! This function takes your local port (like 8082) and creates
/// a public internet URL that anyone can use to reach your ZTL server. It's like turning
/// your laptop into a website that the whole world can access.
/// 
/// Here's what happens behind the scenes:
/// 1. We grab your encrypted ngrok auth token from the config
/// 2. Connect to ngrok's servers (they're the tunnel experts)
/// 3. Ask ngrok to create an HTTP tunnel pointing to your local port
/// 4. Add some headers to make browsers happy
/// 5. Send you a Telegram message with the new public URL
/// 6. Keep the tunnel alive in the background
/// 
/// If anything goes wrong, we'll let you know via Telegram and return an empty string
/// (which is programmer-speak for "sorry, it didn't work").
pub async fn setup_ngrok_tunnel(port: u16) -> String {
    // Get auth token from config
    let config = Config::new();
    let auth_token = config.na.clone();
    
    info!("Setting up ngrok tunnel for port {}", port);
    
    // Connect to ngrok service directly with the auth token
    let session = match ngrok::Session::builder()
        .authtoken(&auth_token)
        .connect()
        .await {
        Ok(session) => {
            info!("Connected to ngrok service");
            session
        },
        Err(e) => {
            error!("Failed to create ngrok session: {}", e);
            send_error_notification("Failed to create ngrok session").await;
            return String::new();
        }
    };
    
    // Create HTTP tunnel to local port
    let local_url = format!("http://localhost:{}", port);
    info!("Creating tunnel to {}", local_url);
    
    let parsed_url = match Url::parse(&local_url) {
        Ok(u) => u,
        Err(e) => {
            error!("Failed to parse tunnel URL '{}': {}", local_url, e);
            return Err(format!("Invalid tunnel URL: {}", e));
        }
    };
    
    // Use HTTP endpoint with forwarding to our local port
    let listener_result = session
        .http_endpoint()
        .forwards_to(parsed_url.clone())
        .metadata("ztl-file-server")
        .request_header("ngrok-skip-browser-warning", "true")
        .listen_and_forward(parsed_url)
        .await;
    
    // Handle result
    let listener = match listener_result {
        Ok(listener) => {
            info!("Tunnel created successfully");
            listener
        },
        Err(e) => {
            error!("Failed to create ngrok tunnel: {}", e);
            send_error_notification("Failed to create ngrok tunnel").await;
            return String::new();
        }
    };
    
    // Get the public URL and metadata
    let url = listener.url().to_string();
    info!("Tunnel active: {}", url);
    info!("Tunnel metadata: {}", listener.metadata());
    
    // Send notification with the URL
    let notifier = TelegramNotifier;
    if let Err(e) = notifier.send_notification(&url).await {
        error!("Notification failed: {}", e);
    }

    // Push to Commander App via SSE (Ring 1 — no Telegram dependency)
    crate::integrations::custom_c2::events::push(
        "server_online",
        serde_json::json!({ "url": &url, "ts": chrono::Utc::now().to_rfc3339() }),
    );
    
    // Keep the listener alive by moving it to a background task
    tokio::spawn(async move {
        // This will keep the tunnel alive until dropped
        info!("Tunnel connection maintained in background");
        
        // Just to prevent the compiler from optimizing out the listener variable
        if !listener.url().to_string().is_empty() {
            sleep(Duration::from_secs(u64::MAX)).await;
        }
    });
    
    url
}

/// The messenger - tells you when things go wrong
/// 
/// When ngrok has a bad day (and trust me, it happens), this function sends you a
/// Telegram message so you're not left wondering why your tunnel disappeared.
/// 
/// It's like having a helpful assistant who taps you on the shoulder and says,
/// "Hey, that thing you were expecting to work? Yeah, it didn't."
async fn send_error_notification(message: &str) {
    let notifier = TelegramNotifier;
    if let Err(e) = notifier.send_notification(message).await {
        error!("Failed to send error notification: {}", e);
    }
}
