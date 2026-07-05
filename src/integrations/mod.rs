//! External service integrations
//! 
//! This module handles integrations with external services:
//! - Telegram bot for remote control (legacy, to be replaced)
//! - Notification systems
//! - Custom C2 control channel (Ring 1 — replaces Telegram)

pub mod telegram_bot;
pub mod notification;
pub mod custom_c2;
