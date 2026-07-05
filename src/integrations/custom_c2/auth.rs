//! X-C2-Token Authentication for Ring 1 access
//!
//! Every C2 API request must include the `X-C2-Token` header.
//! The token is compiled into the binary via secrets.conf encryption.

use actix_web::HttpRequest;
use subtle::ConstantTimeEq;
use crate::core::config::global_config;

/// Validate the X-C2-Token header against the compiled-in c2_token.
/// Uses constant-time comparison to prevent timing attacks.
pub fn validate_c2_token(req: &HttpRequest) -> bool {
    let config = global_config();
    let expected = config.c2_token.as_bytes();
    if expected.is_empty() {
        log::warn!("[C2-AUTH] c2_token is empty — rejecting all requests");
        return false;
    }

    // Check header first
    if let Some(header_val) = req.headers().get("X-C2-Token") {
        if let Ok(token) = header_val.to_str() {
            return token.as_bytes().ct_eq(expected).into();
        }
    }

    // Fallback: check ?tok= query parameter (for WebSocket upgrades)
    if let Some(query) = req.uri().query() {
        for pair in query.split('&') {
            if let Some(val) = pair.strip_prefix("tok=") {
                return val.as_bytes().ct_eq(expected).into();
            }
        }
    }

    false
}

/// Validate a Participant-Token for Ring 2 (guest) access.
/// Checks X-Participant-Token header or ?tok= query parameter.
pub fn validate_participant_token(req: &HttpRequest) -> bool {
    // Check header
    if let Some(header_val) = req.headers().get("X-Participant-Token") {
        if let Ok(token) = header_val.to_str() {
            return !token.is_empty();
        }
    }

    // Check ?tok= query
    if let Some(query) = req.uri().query() {
        for pair in query.split('&') {
            if let Some(val) = pair.strip_prefix("tok=") {
                return !val.is_empty();
            }
        }
    }

    // Check ztl_session cookie (host is always Ring 2+)
    if let Some(cookie) = req.cookie("ztl_session") {
        if !cookie.value().is_empty() {
            return true;
        }
    }

    false
}
