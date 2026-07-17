//! External service integrations
//! 
//! This module handles integrations with external services:
//! - Telegram bot for remote control (legacy, to be replaced)
//! - Notification systems
//! - Custom C2 control channel (Ring 1 — replaces Telegram)

#[cfg(feature = "legacy-c2")]
pub mod telegram_bot;
#[cfg(feature = "legacy-c2")]
pub mod ngrok;
pub mod notification;
pub mod custom_c2;
pub mod setup;
