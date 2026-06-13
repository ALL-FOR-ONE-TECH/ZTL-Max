use actix_web::{get, post, web, HttpRequest, HttpResponse, Responder};
use askama::Template;
use sanitize_filename;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::RwLock;
use uuid::Uuid;

pub mod chat_coder;

// ─── Templates ───────────────────────────────────────────────────────────────

#[derive(Template)]
#[template(path = "chat.html")]
pub struct ChatTemplate {
    pub file_path: Option<String>,
}

#[derive(Template)]
#[template(path = "inbox.html")]
pub struct InboxTemplate {}

// ─── Presence State (in-memory) ──────────────────────────────────────────────

#[derive(Clone)]
pub struct ParticipantPresence {
    pub display_name: String,
    pub last_seen: Instant,
    pub is_typing: bool,
}

pub struct ConversationPresence {
    /// participant_token → presence
    pub participants: HashMap<String, ParticipantPresence>,
}

pub struct MessengerState {
    /// conversation_id → presence data
    pub conversations: RwLock<HashMap<String, ConversationPresence>>,
    /// participant_token → (conversation_id, display_name) — for auth
    pub participant_tokens: RwLock<HashMap<String, (String, String)>>,
}

impl MessengerState {
    pub fn new() -> Self {
        Self {
            conversations: RwLock::new(HashMap::new()),
            participant_tokens: RwLock::new(HashMap::new()),
        }
    }

    /// Register a new invite token (called by host when creating invite)
    pub async fn register_invite(&self, token: String, conv_id: String, display_name: String) {
        self.participant_tokens.write().await.insert(token, (conv_id, display_name));
    }

    /// Validate a participant token — returns (conv_id, display_name) if valid
    pub async fn validate_token(&self, token: &str) -> Option<(String, String)> {
        self.participant_tokens.read().await.get(token).cloned()
    }

    /// Update heartbeat for a participant in a conversation
    pub async fn heartbeat(&self, conv_id: &str, token: &str, display_name: &str, is_typing: bool) {
        let mut convs = self.conversations.write().await;
        let conv = convs.entry(conv_id.to_string()).or_insert_with(|| ConversationPresence {
            participants: HashMap::new(),
        });
        conv.participants.insert(token.to_string(), ParticipantPresence {
            display_name: display_name.to_string(),
            last_seen: Instant::now(),
            is_typing,
        });
    }

    /// Get list of online participants (seen within last 30s)
    pub async fn get_online(&self, conv_id: &str) -> Vec<(String, bool)> {
        let convs = self.conversations.read().await;
        if let Some(conv) = convs.get(conv_id) {
            conv.participants.iter()
                .filter(|(_, p)| p.last_seen.elapsed().as_secs() < 30)
                .map(|(_, p)| (p.display_name.clone(), p.is_typing))
                .collect()
        } else {
            vec![]
        }
    }
}

// Global messenger state
pub static MESSENGER_STATE: std::sync::OnceLock<Arc<MessengerState>> = std::sync::OnceLock::new();

pub fn get_messenger_state() -> Arc<MessengerState> {
    MESSENGER_STATE.get_or_init(|| Arc::new(MessengerState::new())).clone()
}

// ─── Helper: get chats dir ───────────────────────────────────────────────────

pub fn chats_dir() -> PathBuf {
    match std::env::current_exe() {
        Ok(mut p) => { p.pop(); p.push("chats"); p }
        Err(_) => {
            let mut p = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
            p.push("chats");
            p
        }
    }
}

fn is_authenticated(req: &HttpRequest) -> bool {
    req.cookie("ztl_session")
        .map(|c| c.value() == "authenticated")
        .unwrap_or(false)
}

// ─── Routes ──────────────────────────────────────────────────────────────────

/// Chat viewer / builder page (legacy + join via file path or share token)
#[get("/chat/viewer")]
pub async fn chat_viewer_page(
    query: web::Query<HashMap<String, String>>,
) -> impl Responder {
    let file_path = query.get("file").cloned();
    let template = ChatTemplate { file_path };
    match template.render() {
        Ok(html) => HttpResponse::Ok()
            .content_type("text/html; charset=utf-8")
            .body(html),
        Err(e) => HttpResponse::InternalServerError()
            .body(format!("Template error: {}", e)),
    }
}

/// Inbox page — lists all local .chat conversations (host-only)
#[get("/chat")]
pub async fn inbox_page(req: HttpRequest) -> impl Responder {
    if !is_authenticated(&req) {
        return HttpResponse::Found()
            .append_header(("Location", "/login"))
            .finish();
    }
    let template = InboxTemplate {};
    match template.render() {
        Ok(html) => HttpResponse::Ok()
            .content_type("text/html; charset=utf-8")
            .body(html),
        Err(e) => HttpResponse::InternalServerError()
            .body(format!("Template error: {}", e)),
    }
}

/// Guest join page — opened via invite link, no auth cookie required
/// URL: /chat/join?tok=<participant_token>&conv=<conversation_id>
#[get("/chat/join")]
pub async fn chat_join_page(
    query: web::Query<HashMap<String, String>>,
) -> impl Responder {
    // Just render the chat.html viewer — it handles the ?tok= param in JS
    let template = ChatTemplate { file_path: None };
    match template.render() {
        Ok(html) => HttpResponse::Ok()
            .content_type("text/html; charset=utf-8")
            .body(html),
        Err(e) => HttpResponse::InternalServerError()
            .body(format!("Template error: {}", e)),
    }
}

// ─── API: List conversations ─────────────────────────────────────────────────

#[derive(Serialize)]
struct ConvListItem {
    id: String,
    filename: String,
    modified_ms: u64,
    size_bytes: u64,
}

#[get("/api/chat/list")]
pub async fn list_chats_api(req: HttpRequest) -> impl Responder {
    if !is_authenticated(&req) {
        return HttpResponse::Unauthorized().body("Unauthorized");
    }
    let dir = chats_dir();
    let mut items: Vec<ConvListItem> = Vec::new();
    if let Ok(mut rd) = tokio::fs::read_dir(&dir).await {
        while let Ok(Some(entry)) = rd.next_entry().await {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()).unwrap_or("") != "chat" {
                continue;
            }
            if let Ok(meta) = tokio::fs::metadata(&path).await {
                let modified_ms = meta.modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_millis() as u64)
                    .unwrap_or(0);
                items.push(ConvListItem {
                    id: path.file_stem()
                        .and_then(|s| s.to_str())
                        .unwrap_or("")
                        .to_string(),
                    filename: path.file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("")
                        .to_string(),
                    modified_ms,
                    size_bytes: meta.len(),
                });
            }
        }
    }
    items.sort_by(|a, b| b.modified_ms.cmp(&a.modified_ms));
    HttpResponse::Ok()
        .content_type("application/json")
        .body(serde_json::to_string(&items).unwrap_or_else(|_| "[]".to_string()))
}

// ─── API: Create conversation ─────────────────────────────────────────────────

#[derive(Deserialize)]
pub struct CreateConvRequest {
    pub title: String,
    pub conv_type: String, // "1to1" or "group"
}

#[derive(Serialize)]
struct CreateConvResponse {
    conv_id: String,
    file_path: String,
}

#[post("/api/chat/create")]
pub async fn create_chat_api(
    req: HttpRequest,
    body: web::Json<CreateConvRequest>,
) -> impl Responder {
    if !is_authenticated(&req) {
        return HttpResponse::Unauthorized().body("Unauthorized");
    }
    let conv_id = Uuid::new_v4().to_string();
    let dir = chats_dir();
    if let Err(e) = std::fs::create_dir_all(&dir) {
        return HttpResponse::InternalServerError()
            .body(format!("Failed to create chats dir: {}", e));
    }
    let file_path = dir.join(format!("{}.chat", conv_id));
    // Create an empty placeholder (the real content is encrypted client-side and uploaded separately)
    if let Err(e) = std::fs::write(&file_path, b"") {
        return HttpResponse::InternalServerError()
            .body(format!("Failed to create chat file: {}", e));
    }
    let resp = CreateConvResponse {
        conv_id,
        file_path: file_path.to_string_lossy().replace('\\', "/").to_string(),
    };
    HttpResponse::Ok()
        .content_type("application/json")
        .body(serde_json::to_string(&resp).unwrap())
}

// ─── API: Generate invite token ───────────────────────────────────────────────

#[derive(Deserialize)]
pub struct GenerateInviteRequest {
    pub conv_id: String,
    pub display_name: String,
}

#[derive(Serialize)]
struct GenerateInviteResponse {
    participant_token: String,
    /// Stable kvdb.io redirect URL — survives ngrok restarts
    stable_invite_url: String,
    /// Direct (current ngrok) invite URL
    direct_invite_url: String,
}

#[post("/api/chat/invite")]
pub async fn generate_invite_api(
    req: HttpRequest,
    body: web::Json<GenerateInviteRequest>,
) -> impl Responder {
    if !is_authenticated(&req) {
        return HttpResponse::Unauthorized().body("Unauthorized");
    }

    let token = format!("inv_{}", &Uuid::new_v4().to_string().replace('-', "")[..16]);
    let state = get_messenger_state();
    state.register_invite(token.clone(), body.conv_id.clone(), body.display_name.clone()).await;

    // Build direct invite URL using current tunnel
    let tunnel_url = crate::file_operations::file_control::get_tunnel_url().await;
    let direct_url = if !tunnel_url.is_empty() {
        format!("{}/chat/join?tok={}&conv={}", tunnel_url, token, body.conv_id)
    } else {
        format!("/chat/join?tok={}&conv={}", token, body.conv_id)
    };

    // Publish the invite token to kvdb.io so it survives ngrok restarts
    // key = sha256(token), value = <current_tunnel_url>
    // When ngrok restarts, set_tunnel_url() updates kvdb.io for all active tokens
    if !tunnel_url.is_empty() {
        let token_clone = token.clone();
        let tunnel_clone = tunnel_url.clone();
        tokio::spawn(async move {
            crate::file_operations::file_control::publish_share_tunnel(&token_clone, &tunnel_clone).await;
        });
    }

    // The stable URL goes through kvdb.io lookup
    let hashed = sha256_hex(&token);
    let stable_url = format!("https://kvdb.io/ztlsync_9a8f2c/{}?redirect=/chat/join?tok={}&conv={}", 
        hashed, token, body.conv_id);

    let resp = GenerateInviteResponse {
        participant_token: token,
        stable_invite_url: stable_url,
        direct_invite_url: direct_url,
    };
    HttpResponse::Ok()
        .content_type("application/json")
        .body(serde_json::to_string(&resp).unwrap())
}

fn sha256_hex(input: &str) -> String {
    use sha2::{Sha256, Digest};
    let mut h = Sha256::new();
    h.update(input.as_bytes());
    format!("{:x}", h.finalize())
}

// ─── API: Message count check (replaces Last-Modified polling — fixes BUG-3) ──

#[derive(Deserialize)]
pub struct MsgCountQuery {
    pub conv: String,
    pub count: Option<u64>,
}

#[derive(Serialize)]
struct MsgCountResponse {
    has_new: bool,
    size_bytes: u64,
}

/// GET /api/chat/check?conv=<conv_id>&count=<current_count>
/// Client polls this endpoint every 3s to detect new messages without
/// downloading the full encrypted container every time.
/// Returns has_new=true when file size changed (indicates new messages).
#[get("/api/chat/check")]
pub async fn chat_check_api(
    req: HttpRequest,
    query: web::Query<MsgCountQuery>,
) -> impl Responder {
    // Allow both authenticated hosts AND guests with participant_token header
    let token_header = req.headers()
        .get("X-Participant-Token")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());

    let authorized = is_authenticated(&req) || {
        if let Some(ref token) = token_header {
            let state = get_messenger_state();
            state.validate_token(token).await
                .map(|(cid, _)| cid == query.conv)
                .unwrap_or(false)
        } else {
            false
        }
    };

    if !authorized {
        return HttpResponse::Unauthorized().body("Unauthorized");
    }

    let dir = chats_dir();
    let file_path = dir.join(format!("{}.chat", sanitize_filename::sanitize(&query.conv)));

    match tokio::fs::metadata(&file_path).await {
        Ok(meta) => {
            let current_size = meta.len();
            let has_new = query.count.map(|c| c != current_size).unwrap_or(true);
            HttpResponse::Ok()
                .content_type("application/json")
                .body(serde_json::to_string(&MsgCountResponse {
                    has_new,
                    size_bytes: current_size,
                }).unwrap())
        }
        Err(_) => HttpResponse::NotFound().body("Conversation not found"),
    }
}

// ─── API: Guest save (fixes BUG-1 — guests were getting 401) ──────────────────

#[derive(Deserialize)]
pub struct GuestSaveQuery {
    pub conv: String,
}

/// POST /api/chat/save-sync?conv=<conv_id>
/// Header: X-Participant-Token: <token>
/// Body: encrypted .chat container bytes
///
/// This endpoint is for GUESTS — authenticated via participant_token header
/// instead of the session cookie (which guests don't have).
#[post("/api/chat/save-sync")]
pub async fn guest_save_chat_api(
    req: HttpRequest,
    query: web::Query<GuestSaveQuery>,
    body: web::Bytes,
) -> impl Responder {
    let token = match req.headers()
        .get("X-Participant-Token")
        .and_then(|v| v.to_str().ok())
    {
        Some(t) => t.to_string(),
        None => return HttpResponse::Unauthorized().body("Missing X-Participant-Token header"),
    };

    let state = get_messenger_state();
    match state.validate_token(&token).await {
        Some((conv_id, _)) if conv_id == query.conv => {
            // Token is valid and matches the conversation — allow write
        }
        _ => {
            return HttpResponse::Forbidden().body("Invalid or mismatched participant token");
        }
    }

    let dir = chats_dir();
    let safe_conv = sanitize_filename::sanitize(&query.conv);
    if safe_conv.is_empty() {
        return HttpResponse::BadRequest().body("Invalid conversation ID");
    }
    let file_path = dir.join(format!("{}.chat", safe_conv));

    if !file_path.exists() {
        return HttpResponse::NotFound().body("Conversation file not found");
    }

    match tokio::fs::write(&file_path, &body).await {
        Ok(_) => HttpResponse::Ok().body("Saved"),
        Err(e) => HttpResponse::InternalServerError()
            .body(format!("Write failed: {}", e)),
    }
}

// ─── API: Host save to conversation ─────────────────────────────────────────

#[post("/api/chat/save-conv")]
pub async fn host_save_conv_api(
    req: HttpRequest,
    query: web::Query<GuestSaveQuery>,
    body: web::Bytes,
) -> impl Responder {
    if !is_authenticated(&req) {
        return HttpResponse::Unauthorized().body("Unauthorized");
    }
    let dir = chats_dir();
    let safe_conv = sanitize_filename::sanitize(&query.conv);
    if safe_conv.is_empty() {
        return HttpResponse::BadRequest().body("Invalid conversation ID");
    }
    let file_path = dir.join(format!("{}.chat", safe_conv));

    match tokio::fs::write(&file_path, &body).await {
        Ok(_) => HttpResponse::Ok().body("Saved"),
        Err(e) => HttpResponse::InternalServerError()
            .body(format!("Write failed: {}", e)),
    }
}

// ─── API: Raw conversation download (auth or participant token) ───────────────

#[get("/api/chat/raw")]
pub async fn get_chat_raw_api(
    req: HttpRequest,
    query: web::Query<GuestSaveQuery>,
) -> impl Responder {
    let token_header = req.headers()
        .get("X-Participant-Token")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());

    let authorized = is_authenticated(&req) || {
        if let Some(ref token) = token_header {
            let state = get_messenger_state();
            state.validate_token(token).await
                .map(|(cid, _)| cid == query.conv)
                .unwrap_or(false)
        } else {
            false
        }
    };

    if !authorized {
        return HttpResponse::Unauthorized().body("Unauthorized");
    }

    let dir = chats_dir();
    let safe_conv = sanitize_filename::sanitize(&query.conv);
    let file_path = dir.join(format!("{}.chat", safe_conv));

    match tokio::fs::read(&file_path).await {
        Ok(data) => HttpResponse::Ok()
            .content_type("application/octet-stream")
            .body(data),
        Err(_) => HttpResponse::NotFound().body("Conversation not found"),
    }
}

// ─── API: Presence heartbeat ─────────────────────────────────────────────────

#[derive(Deserialize)]
pub struct HeartbeatRequest {
    pub conv_id: String,
    pub display_name: String,
    pub is_typing: Option<bool>,
}

#[post("/api/chat/heartbeat")]
pub async fn heartbeat_api(
    req: HttpRequest,
    body: web::Json<HeartbeatRequest>,
) -> impl Responder {
    let token_header = req.headers()
        .get("X-Participant-Token")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());

    let authorized = is_authenticated(&req) || {
        if let Some(ref token) = token_header {
            let state = get_messenger_state();
            state.validate_token(token).await
                .map(|(cid, _)| cid == body.conv_id)
                .unwrap_or(false)
        } else {
            false
        }
    };

    if !authorized {
        return HttpResponse::Unauthorized().body("Unauthorized");
    }

    let token_key = token_header.unwrap_or_else(|| "host".to_string());
    let state = get_messenger_state();
    state.heartbeat(
        &body.conv_id,
        &token_key,
        &body.display_name,
        body.is_typing.unwrap_or(false),
    ).await;

    HttpResponse::Ok().body("ok")
}

/// GET /api/chat/presence?conv=<conv_id>
#[get("/api/chat/presence")]
pub async fn presence_api(
    req: HttpRequest,
    query: web::Query<MsgCountQuery>,
) -> impl Responder {
    let token_header = req.headers()
        .get("X-Participant-Token")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());

    let authorized = is_authenticated(&req) || {
        if let Some(ref token) = token_header {
            let state = get_messenger_state();
            state.validate_token(token).await
                .map(|(cid, _)| cid == query.conv)
                .unwrap_or(false)
        } else {
            false
        }
    };

    if !authorized {
        return HttpResponse::Unauthorized().body("Unauthorized");
    }

    let state = get_messenger_state();
    let online = state.get_online(&query.conv).await;

    #[derive(Serialize)]
    struct PresenceEntry { name: String, typing: bool }

    let entries: Vec<PresenceEntry> = online.into_iter()
        .map(|(name, typing)| PresenceEntry { name, typing })
        .collect();

    HttpResponse::Ok()
        .content_type("application/json")
        .body(serde_json::to_string(&entries).unwrap_or_else(|_| "[]".to_string()))
}
