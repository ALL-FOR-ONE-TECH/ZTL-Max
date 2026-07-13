//! External service integrations
//! 
//! This module handles integrations with external services:
//! - Telegram bot for remote control
//! - Notification systems

#[cfg(feature = "legacy-c2")]
pub mod telegram_bot;
#[cfg(feature = "legacy-c2")]
pub mod ngrok;
pub mod notification;
