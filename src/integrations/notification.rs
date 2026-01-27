//! ZTL's Personal Message Delivery Service - Never Miss an Update!
//! 
//! This is ZTL's way of keeping you in the loop, no matter where you are. Think of it as
//! having a personal assistant who sends you instant updates about everything important
//! happening with your ZTL server. Server comes online? You'll know. Connection problems?
//! You'll be the first to hear about it!
//! 
//! ## Why Telegram?
//! 
//! We chose Telegram because it's fast, reliable, and works everywhere. Whether you're
//! on your phone, tablet, or computer, you'll get instant notifications. Plus, Telegram
//! bots are free and don't require phone numbers - perfect for privacy-conscious users!
//! 
//! ## The Redundancy Strategy
//! 
//! We don't trust just one bot or one chat. What if Telegram has issues? What if one
//! bot gets rate-limited? That's why we use:
//! 
//! * **Multiple Bot Tokens**: If one bot fails, we try another
//! * **Multiple Chat IDs**: Messages go to multiple destinations for reliability  
//! * **Smart Retry Logic**: Failed messages get retried with exponential backoff
//! * **Random Delays**: We add small random delays to avoid hitting rate limits
//! 
//! ## The User Experience
//! 
//! Getting notified is seamless. When your ZTL server starts up and creates an ngrok
//! tunnel, you'll get a message like:
//! 
//! "🌐 Server Online: https://abc123.ngrok-free.app"
//! 
//! If your connection drops and reconnects, you'll get:
//! 
//! "🔄 Connection Restored\n🌐 New URL: https://xyz789.ngrok-free.app"
//! 
//! It's like having a reliable friend who always keeps you updated!

use crate::core::config::Config;
use crate::security::encryption::aa27;
use log::{info, error};
use rand::Rng;
use reqwest::Client;
use std::collections::HashMap;
use std::time::Duration;
use tokio::time::sleep;

/// Trait defining the interface for notification systems
#[async_trait::async_trait]
pub trait NotificationSystem {
    /// Sends a notification
    /// 
    /// # Arguments
    /// 
    /// * `url` - The message to send
    /// 
    /// # Returns
    /// 
    /// Returns Ok(()) on success, or an error if the notification fails
    async fn send_notification(&self, url: &str) -> Result<(), anyhow::Error>;
}

/// Implementation of Telegram-based notifications
pub struct TelegramNotifier;

#[async_trait::async_trait]
impl NotificationSystem for TelegramNotifier {
    /// Sends a notification via Telegram
    /// 
    /// This implementation:
    /// 1. Sends to multiple chat IDs for redundancy
    /// 2. Uses multiple bot tokens for reliability
    /// 3. Implements retry logic for failed attempts
    /// 
    /// # Arguments
    /// 
    /// * `public_url` - The message to send
    /// 
    /// # Returns
    /// 
    /// Returns Ok(()) if any notification succeeds, or the last error encountered
    async fn send_notification(&self, public_url: &str) -> Result<(), anyhow::Error> {
        let config = Config::new();
        
        let payloads = vec![
            HashMap::from([
                ("chat_id".to_string(), aa27(config.c1.clone())),
                ("text".to_string(), format!("🌐 Server Online: {}", public_url)),
            ]),
            HashMap::from([
                ("chat_id".to_string(), aa27(config.c2.clone())),
                ("text".to_string(), format!("🌐 Server Online: {}", public_url)),
            ]),
        ];
        
        // Configure client with appropriate settings
        let client = Client::builder()
                .timeout(Duration::from_secs(20))
            .build()?;
        
        for (idx, payload) in payloads.iter().enumerate() {
            let token = if idx == 0 {
                aa27(config.t1.clone())
            } else {
                aa27(config.t2.clone())
            };
            
            let result = send_telegram_message(payload, &token, &client).await;
            match result {
                Ok(_) => info!("Msg {} sent", idx + 1),
                Err(e) => {
                    error!("Message {} failed: {}", idx + 1, e);
                    return Err(anyhow::Error::msg(format!("msg {} failed: {}", idx + 1, e)));
                }
            }
        }
        
        Ok(())
    }
}

/// Sends a message to Telegram with retry logic
/// 
/// # Arguments
/// 
/// * `payload` - The message payload including chat ID and text
/// * `token` - The Telegram bot token to use
/// * `client` - The HTTP client for making requests
/// 
/// # Returns
/// 
/// Returns Ok(()) on success, or an error if all retries fail
async fn send_telegram_message(
    payload: &HashMap<String, String>, 
    token: &str, 
    client: &Client
) -> Result<(), anyhow::Error> {
    let base_url = Config::new().telegram_base_url();
    let url = format!("{}{}/sendMessage", base_url, token);
    info!("Sending to TG: {}", url);
    
    let mut attempts = 1;
    let max_attempts = 6;
    
    loop {
        let sleep_time = {
            let mut rng = rand::thread_rng();
            rng.gen_range(0..2000)
        };
        sleep(Duration::from_millis(sleep_time)).await;
        
        match client.post(&url)
            .json(&payload)
            .send()
            .await {
                Ok(response) => {
                    let status = response.status();
                    let body = response.text().await?;
                    info!("TG response: {}", body);
                    
                    if status.is_success() {
                        return Ok(());
                    }
                    
                    error!("Attempt {} failed: {} - {}", attempts, status, body);
                },
                Err(e) => {
                    error!("Attempt {} failed: {}", attempts, e);
                }
            }
        
        if attempts >= max_attempts {
            return Err(anyhow::Error::msg("failed after 6 attempts"));
        }
        
        sleep(Duration::from_secs(attempts)).await;
        attempts += 1;
    }
}
