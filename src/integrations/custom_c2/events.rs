//! SSE Event Bus — The Heart of Ring 1
//!
//! Global broadcast channel that replaces Telegram notifications.
//! Any part of ZTL can push events; all connected Commander apps receive them.
//!
//! Event types:
//!   server_online  — ZTL started
//!   tunnel_changed — ngrok URL changed
//!   call_invite    — incoming call for guest
//!   call_ended     — call hung up
//!   c2_result      — command output ready
//!   alert          — security event
//!   heartbeat      — keepalive (every 30s)

use actix_web::{get, web, HttpRequest, HttpResponse};
use once_cell::sync::OnceCell;
use tokio::sync::broadcast;
use std::time::Duration;

/// Global SSE broadcast channel — 512 message buffer
static C2_BUS: OnceCell<broadcast::Sender<String>> = OnceCell::new();

/// Get or create the global event bus.
pub fn bus() -> &'static broadcast::Sender<String> {
    C2_BUS.get_or_init(|| broadcast::channel(512).0)
}

/// Push an event to all connected SSE listeners.
/// Call this from ANYWHERE in ZTL to broadcast an event.
///
/// # Example
/// ```ignore
/// push("server_online", json!({"url": "https://abc.ngrok.app"}));
/// push("call_invite", json!({"room_id": "room-123", "caller": "Host"}));
/// ```
pub fn push(event_type: &str, data: serde_json::Value) {
    let msg = format!("event: {}\ndata: {}\n\n", event_type, data);
    let _ = bus().send(msg);
    log::debug!("[C2-SSE] Pushed event: {} → {} listeners", event_type, bus().receiver_count());
}

/// GET /api/c2/events — Ring 1 SSE stream (requires X-C2-Token)
#[get("/api/c2/events")]
pub async fn c2_events_handler(req: HttpRequest) -> HttpResponse {
    if !super::auth::validate_c2_token(&req) {
        return HttpResponse::Unauthorized().body("Invalid C2 token");
    }

    sse_stream_response().await
}

/// GET /api/chat/events — Ring 2 SSE stream (requires Participant-Token)
#[get("/api/chat/events")]
pub async fn chat_events_handler(req: HttpRequest) -> HttpResponse {
    if !super::auth::validate_participant_token(&req) {
        return HttpResponse::Unauthorized().body("Invalid participant token");
    }

    sse_stream_response().await
}

/// Create an SSE streaming response that subscribes to the global bus.
async fn sse_stream_response() -> HttpResponse {
    let mut rx = bus().subscribe();

    let stream = async_stream::stream! {
        // Send initial connection event
        yield Ok::<_, actix_web::Error>(
            web::Bytes::from("event: connected\ndata: {\"status\":\"ok\"}\n\n")
        );

        // Heartbeat + event loop
        loop {
            tokio::select! {
                // Wait for next event from broadcast bus
                result = rx.recv() => {
                    match result {
                        Ok(msg) => {
                            yield Ok(web::Bytes::from(msg));
                        }
                        Err(broadcast::error::RecvError::Lagged(n)) => {
                            log::warn!("[C2-SSE] Client lagged by {} messages", n);
                            let lag_msg = format!(
                                "event: warning\ndata: {{\"lagged\":{}}}\n\n", n
                            );
                            yield Ok(web::Bytes::from(lag_msg));
                        }
                        Err(broadcast::error::RecvError::Closed) => {
                            break;
                        }
                    }
                }
                // Send heartbeat every 30 seconds to keep connection alive
                _ = tokio::time::sleep(Duration::from_secs(30)) => {
                    yield Ok(web::Bytes::from("event: heartbeat\ndata: {}\n\n"));
                }
            }
        }
    };

    HttpResponse::Ok()
        .content_type("text/event-stream")
        .append_header(("Cache-Control", "no-cache"))
        .append_header(("Connection", "keep-alive"))
        .append_header(("Access-Control-Allow-Origin", "*"))
        .append_header(("Access-Control-Allow-Headers", "X-C2-Token, X-Participant-Token"))
        .streaming(stream)
}
