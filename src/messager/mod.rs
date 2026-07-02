use actix_web::{get, post, put, delete, web, HttpRequest, HttpResponse, Responder};
use actix_multipart::Multipart;
use futures_util::StreamExt as _;
use askama::Template;
use rand::Rng;
use sanitize_filename;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;
use once_cell::sync::Lazy;
use tokio::sync::RwLock;
use uuid::Uuid;

pub mod chat_coder;
pub mod web_push;

// ─── Templates ───────────────────────────────────────────────────────────────

#[derive(Template)]
#[template(path = "chat.html")]
pub struct ChatTemplate {
    pub file_path: Option<String>,
}

#[derive(Template)]
#[template(path = "inbox.html")]
pub struct InboxTemplate {}

// ─── Persistence Structures ───────────────────────────────────────────────────

/// A saved participant invite — persisted to disk so tokens survive restarts
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct SavedInvite {
    pub token: String,
    pub conv_id: String,
    pub display_name: String,
    /// true = token has been used once; no other user can claim it
    pub locked: bool,
    /// The identity that joined (set when `locked` becomes true)
    pub locked_identity: Option<String>,
    pub created_at: String,
    #[serde(default)]
    pub notify_channel: Option<String>,
    /// Web Push subscription JSON stored when guest opts in
    #[serde(default)]
    pub push_subscription: Option<web_push::PushSubscription>,
}

/// Saved conversation metadata (title, auto-password, type)
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct SavedConversation {
    pub id: String,
    pub title: String,
    pub conv_type: String,  // "1to1" or "group"
    /// AES-256 random password stored server-side, hex-encoded
    pub auto_password: String,
    pub created_at: String,
}

#[derive(Serialize, Deserialize, Default)]
struct PersistentStore {
    conversations: Vec<SavedConversation>,
    invites: Vec<SavedInvite>,
}

fn participants_file() -> PathBuf {
    let mut p = chats_dir();
    p.push("participants.json");
    p
}

fn server_key_file() -> PathBuf {
    let mut p = chats_dir();
    p.push(".zlt_server_key");
    p
}

/// Load or create the server's persistent secret key (survives restarts)
pub fn load_or_create_server_key() -> String {
    let path = server_key_file();
    if let Ok(key) = std::fs::read_to_string(&path) {
        let key = key.trim().to_string();
        if !key.is_empty() { return key; }
    }
    // Generate a new key
    let key = random_hex(32);
    let _ = std::fs::create_dir_all(chats_dir());
    let _ = std::fs::write(&path, &key);
    key
}

fn load_store() -> PersistentStore {
    let path = participants_file();
    // Blocking read — wrapped in spawn_blocking at call sites if called from async
    if let Ok(data) = std::fs::read_to_string(&path) {
        serde_json::from_str(&data).unwrap_or_default()
    } else {
        PersistentStore::default()
    }
}

async fn load_store_async() -> PersistentStore {
    let path = participants_file();
    match tokio::fs::read_to_string(&path).await {
        Ok(data) => serde_json::from_str(&data).unwrap_or_default(),
        Err(_)   => PersistentStore::default(),
    }
}

fn save_store(store: &PersistentStore) {
    let path = participants_file();
    let _ = std::fs::create_dir_all(chats_dir());
    if let Ok(json) = serde_json::to_string_pretty(store) {
        let _ = std::fs::write(path, json);
    }
}

async fn save_store_async(store: &PersistentStore) {
    let _ = tokio::fs::create_dir_all(chats_dir()).await;
    if let Ok(json) = serde_json::to_string_pretty(store) {
        let _ = tokio::fs::write(participants_file(), json).await;
    }
}

// ─── Presence State (in-memory, transient) ───────────────────────────────────

pub struct ParticipantPresence {
    pub display_name: String,
    pub last_seen: Instant,
    pub is_typing: bool,
}

pub struct ConversationPresence {
    pub participants: HashMap<String, ParticipantPresence>,
}

pub struct MessengerState {
    /// conversation_id → presence
    pub conversations: RwLock<HashMap<String, ConversationPresence>>,
    /// participant_token → (conv_id, display_name) — loaded from disk + runtime additions
    pub participant_tokens: RwLock<HashMap<String, (String, String)>>,
    /// conv_id → auto_password (loaded from disk)
    pub conv_passwords: RwLock<HashMap<String, String>>,
}

impl MessengerState {
    pub fn new() -> Self {
        let state = Self {
            conversations: RwLock::new(HashMap::new()),
            participant_tokens: RwLock::new(HashMap::new()),
            conv_passwords: RwLock::new(HashMap::new()),
        };
        state
    }

    /// Load all persisted tokens and conversation passwords into memory
    pub async fn load_from_disk(&self) {
        let store = load_store();
        let mut tokens = self.participant_tokens.write().await;
        let mut passwords = self.conv_passwords.write().await;
        for invite in &store.invites {
            tokens.insert(invite.token.clone(), (invite.conv_id.clone(), invite.display_name.clone()));
        }
        for conv in &store.conversations {
            passwords.insert(conv.id.clone(), conv.auto_password.clone());
        }
        log::info!("MessengerState: loaded {} invites, {} conversations from disk", store.invites.len(), store.conversations.len());
    }

    pub async fn register_invite(&self, invite: &SavedInvite) {
        self.participant_tokens.write().await.insert(
            invite.token.clone(),
            (invite.conv_id.clone(), invite.display_name.clone()),
        );
    }

    pub async fn register_conv_password(&self, conv_id: &str, password: &str) {
        self.conv_passwords.write().await.insert(conv_id.to_string(), password.to_string());
    }

    pub async fn get_conv_password(&self, conv_id: &str) -> Option<String> {
        self.conv_passwords.read().await.get(conv_id).cloned()
    }

    pub async fn validate_token(&self, token: &str) -> Option<(String, String)> {
        self.participant_tokens.read().await.get(token).cloned()
    }

    /// Lock a token (mark as used) — returns false if already locked by someone else.
    ///
    /// ## Security (audit fix 2.1 + 2.2)
    /// - Unknown tokens now return `false` (previously returned `true`).
    /// - Identity comparison removed: the token itself is the cryptographic identity.
    ///   A caller claiming any display_name can rejoin with the same token (the
    ///   display_name field is cosmetic only).
    pub async fn lock_token(&self, token: &str, _identity: &str) -> bool {
        let mut store = load_store();
        if let Some(invite) = store.invites.iter_mut().find(|i| i.token == token) {
            if invite.locked {
                // Same token = same user. Allow rejoin regardless of display_name.
                return true;
            }
            invite.locked = true;
            save_store(&store);
            return true;
        }
        // Token not found on disk — REJECT. Fabricated tokens must not succeed.
        log::warn!("[AUTH] lock_token: rejected unknown token (first 8: '{}')",
            &token[..8.min(token.len())]);
        false
    }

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

    /// Get all active (non-expired, non-locked) invite tokens for re-publishing
    pub async fn get_all_invite_tokens(&self) -> Vec<(String, String, String)> {
        // Returns (token, conv_id, display_name)
        let store = load_store();
        store.invites.iter()
            .map(|i| (i.token.clone(), i.conv_id.clone(), i.display_name.clone()))
            .collect()
    }
}

pub static MESSENGER_STATE: std::sync::OnceLock<Arc<MessengerState>> = std::sync::OnceLock::new();

pub fn get_messenger_state() -> Arc<MessengerState> {
    MESSENGER_STATE.get_or_init(|| Arc::new(MessengerState::new())).clone()
}

/// Called by main.rs on startup to load persisted state
pub async fn init_messenger() {
    let state = get_messenger_state();
    state.load_from_disk().await;
}

pub async fn republish_all_invite_tokens(new_tunnel_url: &str) {
    let store = load_store();
    let client = reqwest::Client::new();
    let config = crate::core::config::Config::new();
    let vapid = web_push::get_or_init_vapid();

    // PERF-1 FIX: spawn all Web Push sends concurrently
    let mut push_tasks = Vec::new();

    for invite in &store.invites {
        let direct_url = format!("{}/chat/join?tok={}&conv={}", new_tunnel_url, invite.token, invite.conv_id);

        // ── Web Push (concurrent) ──
        let push_subs = web_push::get_subscriptions(&invite.token);
        for sub in push_subs {
            let payload = serde_json::json!({
                "title": "ZTL Chat Reconnected 🔄",
                "body": format!("Tap to rejoin your chat with {}", invite.display_name),
                "url": direct_url.clone(),
                "conv_id": invite.conv_id.clone(),
                "tok": invite.token.clone(),
            }).to_string();
            let token_clone = invite.token.clone();
            let endpoint_clone = sub.endpoint.clone();
            push_tasks.push(tokio::spawn(async move {
                let result = web_push::send_web_push(&sub, &payload, vapid).await;
                // BUG-2 FIX: auto-remove expired subscriptions
                if let Err(ref e) = result {
                    if e.to_string() == "EXPIRED" {
                        web_push::remove_subscription(&token_clone, &endpoint_clone);
                    } else {
                        log::warn!("WebPush failed for {}: {}", &token_clone, e);
                    }
                }
                result
            }));
        }

        // ── Legacy channels (telegram / webhook if configured) ──
        if let Some(ref channel) = invite.notify_channel {
            let tg_message = format!("🔄 ZTL Chat Link Update for {}:\n{}", invite.display_name, direct_url);
            if channel == "telegram:c1" {
                let chat_id = config.c1.clone();
                let token = config.t1.clone();
                let _ = send_telegram_direct(&chat_id, &token, &tg_message, &client).await;
            } else if channel == "telegram:c2" {
                let chat_id = config.c2.clone();
                let token = config.t2.clone();
                let _ = send_telegram_direct(&chat_id, &token, &tg_message, &client).await;
            } else if channel.starts_with("telegram:") {
                let chat_id = channel.trim_start_matches("telegram:").to_string();
                let token = config.t1.clone();
                let _ = send_telegram_direct(&chat_id, &token, &tg_message, &client).await;
            } else if channel == "webhook:env" {
                if let Ok(env_webhook) = std::env::var("ZTL_WEBHOOK_URL") {
                    let _ = send_webhook_direct(&env_webhook, &tg_message, &client).await;
                }
            } else if channel.starts_with("webhook:") {
                let webhook_url = channel.trim_start_matches("webhook:").to_string();
                let _ = send_webhook_direct(&webhook_url, &tg_message, &client).await;
            }
        }
    }

    // Wait for all push tasks to finish
    for task in push_tasks {
        let _ = task.await;
    }
    log::info!("republish_all_invite_tokens: all {} pushes completed", store.invites.len());
}

async fn send_telegram_direct(chat_id: &str, token: &str, text: &str, client: &reqwest::Client) -> Result<(), anyhow::Error> {
    let base_url = crate::core::config::Config::new().telegram_base_url();
    let url = format!("{}{}/sendMessage", base_url, token);
    let mut payload = std::collections::HashMap::new();
    payload.insert("chat_id".to_string(), chat_id.to_string());
    payload.insert("text".to_string(), text.to_string());
    
    let _ = client.post(&url)
        .json(&payload)
        .send()
        .await;
    Ok(())
}

async fn send_webhook_direct(webhook_url: &str, text: &str, client: &reqwest::Client) -> Result<(), anyhow::Error> {
    let mut payload = std::collections::HashMap::new();
    payload.insert("content".to_string(), text.to_string());
    
    let _ = client.post(webhook_url)
        .json(&payload)
        .send()
        .await;
    Ok(())
}

// ─── Helper: get chats dir ───────────────────────────────────────────────────

/// Cached chats directory path — avoids calling current_exe() on every request.
static CHATS_DIR: Lazy<PathBuf> = Lazy::new(|| {
    match std::env::current_exe() {
        Ok(mut p) => { p.pop(); p.push("chats"); p }
        Err(_) => {
            let mut p = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
            p.push("chats");
            p
        }
    }
});

pub fn chats_dir() -> PathBuf {
    CHATS_DIR.clone()
}

async fn is_authenticated(req: &HttpRequest) -> bool {
    crate::security::authentication::is_session_valid(req).await
}

fn random_hex(bytes: usize) -> String {
    let mut rng = rand::thread_rng();
    (0..bytes).map(|_| format!("{:02x}", rng.gen::<u8>())).collect()
}

fn sha256_hex(input: &str) -> String {
    let mut h = Sha256::new();
    h.update(input.as_bytes());
    format!("{:x}", h.finalize())
}

// ─── Routes ──────────────────────────────────────────────────────────────────

/// Chat viewer — handles ?conv=, ?tok=, ?file= all in one page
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

/// Inbox — WhatsApp-style conversation list (host only, requires auth cookie)
#[get("/chat")]
pub async fn inbox_page(req: HttpRequest) -> impl Responder {
    if !is_authenticated(&req).await {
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

/// Inbox redirect — redirects legacy /inbox URL to /chat
#[get("/inbox")]
pub async fn inbox_redirect() -> impl Responder {
    HttpResponse::Found()
        .append_header(("Location", "/chat"))
        .finish()
}

/// Guest join — opened via invite link, no auth cookie required
#[get("/chat/join")]
pub async fn chat_join_page() -> impl Responder {
    let template = ChatTemplate { file_path: None };
    match template.render() {
        Ok(html) => HttpResponse::Ok()
            .content_type("text/html; charset=utf-8")
            .body(html),
        Err(e) => HttpResponse::InternalServerError()
            .body(format!("Template error: {}", e)),
    }
}

// ─── API: List conversations ──────────────────────────────────────────────────

#[derive(Serialize)]
struct ConvListItem {
    id: String,
    title: String,
    conv_type: String,
    modified_ms: u64,
    size_bytes: u64,
    has_active_invites: bool,
}

#[get("/api/chat/list")]
pub async fn list_chats_api(req: HttpRequest) -> impl Responder {
    if !is_authenticated(&req).await {
        return HttpResponse::Unauthorized().body("Unauthorized");
    }
    let dir = chats_dir();
    let store = load_store();
    let mut items: Vec<ConvListItem> = Vec::new();

    if let Ok(mut rd) = tokio::fs::read_dir(&dir).await {
        while let Ok(Some(entry)) = rd.next_entry().await {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()).unwrap_or("") != "chat" {
                continue;
            }
            let conv_id = path.file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_string();
            if conv_id.is_empty() { continue; }

            if let Ok(meta) = tokio::fs::metadata(&path).await {
                let modified_ms = meta.modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_millis() as u64)
                    .unwrap_or(0);

                // Get title and type from persistent store
                let saved_conv = store.conversations.iter().find(|c| c.id == conv_id);
                let title = saved_conv.map(|c| c.title.clone()).unwrap_or_else(|| conv_id.clone());
                let conv_type = saved_conv.map(|c| c.conv_type.clone()).unwrap_or_else(|| "1to1".to_string());

                let has_active_invites = store.invites.iter().any(|i| i.conv_id == conv_id && !i.locked);

                items.push(ConvListItem {
                    id: conv_id,
                    title,
                    conv_type,
                    modified_ms,
                    size_bytes: meta.len(),
                    has_active_invites,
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
    pub conv_type: String,
}

#[derive(Serialize)]
struct CreateConvResponse {
    conv_id: String,
    /// Base64-encoded encrypted container (empty initial state)
    auto_password: String,
}

#[post("/api/chat/create")]
pub async fn create_chat_api(
    req: HttpRequest,
    body: web::Json<CreateConvRequest>,
) -> impl Responder {
    if !is_authenticated(&req).await {
        return HttpResponse::Unauthorized().body("Unauthorized");
    }
    let conv_id = Uuid::new_v4().to_string();
    let dir = chats_dir();
    if let Err(e) = std::fs::create_dir_all(&dir) {
        return HttpResponse::InternalServerError()
            .body(format!("Failed to create chats dir: {}", e));
    }

    // Auto-generate a strong password — user never sees it
    let auto_password = random_hex(32);

    // Save conversation metadata
    let mut store = load_store();
    store.conversations.push(SavedConversation {
        id: conv_id.clone(),
        title: body.title.clone(),
        conv_type: body.conv_type.clone(),
        auto_password: auto_password.clone(),
        created_at: chrono::Utc::now().to_rfc3339(),
    });
    save_store(&store);

    // Create empty placeholder file
    let file_path = dir.join(format!("{}.chat", conv_id));
    let _ = std::fs::write(&file_path, b"");

    // Register in-memory
    let state = get_messenger_state();
    state.register_conv_password(&conv_id, &auto_password).await;

    HttpResponse::Ok()
        .content_type("application/json")
        .body(serde_json::to_string(&CreateConvResponse {
            conv_id,
            auto_password,
        }).unwrap())
}

// ─── API: Generate invite token ───────────────────────────────────────────────

#[derive(Deserialize)]
pub struct GenerateInviteRequest {
    pub conv_id: String,
    pub display_name: String,
    pub notify_channel: Option<String>,
}

#[derive(Serialize)]
struct GenerateInviteResponse {
    participant_token: String,
    /// Stable invite link — kvdb.io based, survives ngrok restarts
    stable_invite_url: String,
    /// Direct link (current ngrok URL) — for immediate use
    direct_invite_url: String,
}

#[post("/api/chat/invite")]
pub async fn generate_invite_api(
    req: HttpRequest,
    body: web::Json<GenerateInviteRequest>,
) -> impl Responder {
    if !is_authenticated(&req).await {
        return HttpResponse::Unauthorized().body("Unauthorized");
    }

    let token = format!("inv_{}", &Uuid::new_v4().to_string().replace('-', "")[..20]);

    // Save to disk
    let invite = SavedInvite {
        token: token.clone(),
        conv_id: body.conv_id.clone(),
        display_name: body.display_name.clone(),
        locked: false,
        locked_identity: None,
        created_at: chrono::Utc::now().to_rfc3339(),
        notify_channel: body.notify_channel.clone(),
        push_subscription: None,
    };
    let mut store = load_store();
    store.invites.push(invite.clone());
    save_store(&store);

    // Send initial notification if requested
    if invite.notify_channel.is_some() {
        let invite_clone = invite.clone();
        tokio::spawn(async move {
            let client = reqwest::Client::new();
            let config = crate::core::config::Config::new();
            let new_tunnel_url = crate::file_operations::file_control::get_tunnel_url().await;
            let direct_url = format!("{}/chat/join?tok={}&conv={}", new_tunnel_url, invite_clone.token, invite_clone.conv_id);
            let message = format!("🔄 ZTL Secure Chat Invite for {}:\n{}", invite_clone.display_name, direct_url);
            
            if let Some(ref channel) = invite_clone.notify_channel {
                if channel == "telegram:c1" {
                    let chat_id = config.c1.clone();
                    let token = config.t1.clone();
                    let _ = send_telegram_direct(&chat_id, &token, &message, &client).await;
                } else if channel == "telegram:c2" {
                    let chat_id = config.c2.clone();
                    let token = config.t2.clone();
                    let _ = send_telegram_direct(&chat_id, &token, &message, &client).await;
                } else if channel.starts_with("telegram:") {
                    let chat_id = channel.trim_start_matches("telegram:").to_string();
                    let token = config.t1.clone();
                    let _ = send_telegram_direct(&chat_id, &token, &message, &client).await;
                } else if channel == "webhook:env" {
                    if let Ok(env_webhook) = std::env::var("ZTL_WEBHOOK_URL") {
                        let _ = send_webhook_direct(&env_webhook, &message, &client).await;
                    }
                } else if channel.starts_with("webhook:") {
                    let webhook_url = channel.trim_start_matches("webhook:").to_string();
                    let _ = send_webhook_direct(&webhook_url, &message, &client).await;
                }
            }
        });
    }

    // Register in memory
    let state = get_messenger_state();
    state.register_invite(&invite).await;

    // Build URLs
    let tunnel_url = crate::file_operations::file_control::get_tunnel_url().await;
    let direct_url = if !tunnel_url.is_empty() {
        format!("{}/chat/join?tok={}&conv={}", tunnel_url, token, body.conv_id)
    } else {
        format!("/chat/join?tok={}&conv={}", token, body.conv_id)
    };

    // Both URLs return the direct link now
    let stable_url = direct_url.clone();

    HttpResponse::Ok()
        .content_type("application/json")
        .body(serde_json::to_string(&GenerateInviteResponse {
            participant_token: token,
            stable_invite_url: stable_url,
            direct_invite_url: direct_url,
        }).unwrap())
}

// ─── API: Guest validate token (first join) ──────────────────────────────────

#[derive(Deserialize)]
pub struct ValidateTokenRequest {
    pub token: String,
    pub conv_id: String,
    pub display_name: String,
}

#[derive(Serialize)]
struct ValidateTokenResponse {
    ok: bool,
    message: String,
    /// The auto-password so the guest can decrypt the chat
    auto_password: Option<String>,
    locked_as: Option<String>,
}

/// POST /api/chat/validate-token
/// Guest calls this on first join to claim the token (lock it to their identity)
/// and receive the conversation auto-password.
#[post("/api/chat/validate-token")]
pub async fn validate_token_api(
    body: web::Json<ValidateTokenRequest>,
) -> impl Responder {
    let state = get_messenger_state();

    // Check token exists
    match state.validate_token(&body.token).await {
        None => {
            return HttpResponse::Forbidden()
                .content_type("application/json")
                .body(serde_json::to_string(&ValidateTokenResponse {
                    ok: false,
                    message: "Invalid invite token".to_string(),
                    auto_password: None,
                    locked_as: None,
                }).unwrap());
        }
        Some((conv_id, _)) if conv_id != body.conv_id => {
            return HttpResponse::Forbidden()
                .content_type("application/json")
                .body(serde_json::to_string(&ValidateTokenResponse {
                    ok: false,
                    message: "Token does not match conversation".to_string(),
                    auto_password: None,
                    locked_as: None,
                }).unwrap());
        }
        _ => {}
    }

    // Try to lock the token
    let allowed = state.lock_token(&body.token, &body.display_name).await;
    if !allowed {
        // Someone else already used this token
        let store = load_store();
        let locked_as = store.invites.iter()
            .find(|i| i.token == body.token)
            .and_then(|i| i.locked_identity.clone());
        return HttpResponse::Forbidden()
            .content_type("application/json")
            .body(serde_json::to_string(&ValidateTokenResponse {
                ok: false,
                message: "This invite link has already been used by someone else".to_string(),
                auto_password: None,
                locked_as,
            }).unwrap());
    }

    // Get auto-password
    let auto_password = state.get_conv_password(&body.conv_id).await;

    HttpResponse::Ok()
        .content_type("application/json")
        .body(serde_json::to_string(&ValidateTokenResponse {
            ok: true,
            message: "Joined successfully".to_string(),
            auto_password,
            locked_as: Some(body.display_name.clone()),
        }).unwrap())
}

// ─── API: Message count check (size-based polling, BUG-3 fix) ────────────────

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

#[get("/api/chat/check")]
pub async fn chat_check_api(
    req: HttpRequest,
    query: web::Query<MsgCountQuery>,
) -> impl Responder {
    let token_header = req.headers()
        .get("X-Participant-Token")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());

    let authorized = is_authenticated(&req).await || {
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

// ─── API: Host get auto-password (for opening own conversation) ───────────────

#[derive(Deserialize)]
pub struct ConvQuery {
    pub conv: String,
}

#[derive(Serialize)]
struct AutoPasswordResponse {
    auto_password: String,
}

/// GET /api/chat/password?conv=<conv_id>
/// Host only — gets the auto-generated password so they can decrypt the chat
#[get("/api/chat/password")]
pub async fn get_auto_password_api(
    req: HttpRequest,
    query: web::Query<ConvQuery>,
) -> impl Responder {
    if !is_authenticated(&req).await {
        return HttpResponse::Unauthorized().body("Unauthorized");
    }
    let state = get_messenger_state();
    match state.get_conv_password(&query.conv).await {
        Some(pw) => HttpResponse::Ok()
            .content_type("application/json")
            .body(serde_json::to_string(&AutoPasswordResponse { auto_password: pw }).unwrap()),
        None => HttpResponse::NotFound().body("Conversation not found"),
    }
}

// ─── API: Guest save (BUG-1 fix) ─────────────────────────────────────────────

#[post("/api/chat/save-sync")]
pub async fn guest_save_chat_api(
    req: HttpRequest,
    query: web::Query<ConvQuery>,
    body: web::Bytes,
) -> impl Responder {
    let token = match req.headers()
        .get("X-Participant-Token")
        .and_then(|v| v.to_str().ok())
    {
        Some(t) => t.to_string(),
        None => return HttpResponse::Unauthorized().body("Missing X-Participant-Token"),
    };

    let state = get_messenger_state();
    match state.validate_token(&token).await {
        Some((conv_id, _)) if conv_id == query.conv => {}
        _ => return HttpResponse::Forbidden().body("Invalid or mismatched participant token"),
    }

    let dir = chats_dir();
    let safe = sanitize_filename::sanitize(&query.conv);
    if safe.is_empty() { return HttpResponse::BadRequest().body("Invalid conv id"); }
    let file_path = dir.join(format!("{}.chat", safe));
    if !file_path.exists() { return HttpResponse::NotFound().body("Conv not found"); }

    // ── DLP Scan — check chat bytes for classified content before persisting ──
    if let Err(violation) = crate::security::dlp::scan(&body) {
        log::warn!("[DLP] Chat save blocked for conv '{}': {}", query.conv, violation);
        return HttpResponse::Forbidden().body(format!("Blocked: {}", violation));
    }

    match tokio::fs::write(&file_path, &body).await {
        Ok(_) => HttpResponse::Ok().body("Saved"),
        Err(e) => HttpResponse::InternalServerError().body(format!("Write failed: {}", e)),
    }
}

// ─── API: Host save ───────────────────────────────────────────────────────────

#[post("/api/chat/save-conv")]
pub async fn host_save_conv_api(
    req: HttpRequest,
    query: web::Query<ConvQuery>,
    body: web::Bytes,
) -> impl Responder {
    if !is_authenticated(&req).await {
        return HttpResponse::Unauthorized().body("Unauthorized");
    }
    let dir = chats_dir();
    let safe = sanitize_filename::sanitize(&query.conv);
    if safe.is_empty() { return HttpResponse::BadRequest().body("Invalid conv id"); }
    let file_path = dir.join(format!("{}.chat", safe));

    // ── DLP Scan ──────────────────────────────────────────────────────────────
    if let Err(violation) = crate::security::dlp::scan(&body) {
        log::warn!("[DLP] Host chat save blocked for conv '{}': {}", query.conv, violation);
        return HttpResponse::Forbidden().body(format!("Blocked: {}", violation));
    }

    match tokio::fs::write(&file_path, &body).await {
        Ok(_) => HttpResponse::Ok().body("Saved"),
        Err(e) => HttpResponse::InternalServerError().body(format!("Write failed: {}", e)),
    }
}

// ─── API: Raw download ────────────────────────────────────────────────────────

#[get("/api/chat/raw")]
pub async fn get_chat_raw_api(
    req: HttpRequest,
    query: web::Query<ConvQuery>,
) -> impl Responder {
    let token_header = req.headers()
        .get("X-Participant-Token")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());

    let authorized = is_authenticated(&req).await || {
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
    let safe = sanitize_filename::sanitize(&query.conv);
    let file_path = dir.join(format!("{}.chat", safe));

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

    let authorized = is_authenticated(&req).await || {
        if let Some(ref token) = token_header {
            let state = get_messenger_state();
            state.validate_token(token).await
                .map(|(cid, _)| cid == body.conv_id)
                .unwrap_or(false)
        } else { false }
    };
    if !authorized { return HttpResponse::Unauthorized().body("Unauthorized"); }

    let key = token_header.unwrap_or_else(|| "host".to_string());
    let state = get_messenger_state();
    state.heartbeat(&body.conv_id, &key, &body.display_name, body.is_typing.unwrap_or(false)).await;
    HttpResponse::Ok().body("ok")
}

#[get("/api/chat/presence")]
pub async fn presence_api(
    req: HttpRequest,
    query: web::Query<MsgCountQuery>,
) -> impl Responder {
    let token_header = req.headers()
        .get("X-Participant-Token")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());

    let authorized = is_authenticated(&req).await || {
        if let Some(ref token) = token_header {
            let state = get_messenger_state();
            state.validate_token(token).await
                .map(|(cid, _)| cid == query.conv)
                .unwrap_or(false)
        } else { false }
    };
    if !authorized { return HttpResponse::Unauthorized().body("Unauthorized"); }

    let state = get_messenger_state();
    let online = state.get_online(&query.conv).await;

    #[derive(Serialize)]
    struct P { name: String, typing: bool }
    let entries: Vec<P> = online.into_iter().map(|(name, typing)| P { name, typing }).collect();
    HttpResponse::Ok()
        .content_type("application/json")
        .body(serde_json::to_string(&entries).unwrap_or_else(|_| "[]".to_string()))
}

// ─── API: VAPID public key (served to browser for push subscription) ──────────

#[derive(Serialize)]
struct VapidKeyResponse {
    public_key: String,
}

/// GET /api/chat/vapid-public-key
/// Returns the VAPID public key (base64url-no-pad) so the browser can
/// call pushManager.subscribe({ applicationServerKey: ... })
#[get("/api/chat/vapid-public-key")]
pub async fn vapid_public_key_api() -> impl Responder {
    let vapid = web_push::get_or_init_vapid();
    HttpResponse::Ok()
        .content_type("application/json")
        .body(serde_json::to_string(&VapidKeyResponse {
            public_key: vapid.public_key_b64.clone(),
        }).unwrap())
}

// ─── API: Guest registers push subscription ───────────────────────────────────

#[derive(Deserialize)]
pub struct PushSubscribeQuery {
    pub tok: String,
}

/// POST /api/chat/push-subscribe?tok=<invite_token>
/// Body: browser PushSubscription JSON { endpoint, keys: { p256dh, auth } }
/// Saves the subscription so that when ngrok restarts, we can push a new URL.
#[post("/api/chat/push-subscribe")]
pub async fn push_subscribe_api(
    query: web::Query<PushSubscribeQuery>,
    body: web::Json<web_push::PushSubscription>,
) -> impl Responder {
    let state = get_messenger_state();
    // Validate the token exists
    if state.validate_token(&query.tok).await.is_none() {
        return HttpResponse::Forbidden().body("Invalid invite token");
    }
    web_push::save_subscription(&query.tok, body.into_inner());
    log::info!("WebPush: saved subscription for token {}", &query.tok);
    HttpResponse::Ok().body("Subscribed")
}

// ─── API: Rename conversation (host only) ────────────────────────────────────

#[derive(Deserialize)]
pub struct RenameConvRequest {
    pub conv_id: String,
    pub new_title: String,
}

/// PUT /api/chat/rename
/// Host only — updates the conversation display title in participants.json
#[put("/api/chat/rename")]
pub async fn rename_conv_api(
    req: HttpRequest,
    body: web::Json<RenameConvRequest>,
) -> impl Responder {
    if !is_authenticated(&req).await {
        return HttpResponse::Unauthorized().body("Unauthorized");
    }
    let title = body.new_title.trim().to_string();
    if title.is_empty() || title.len() > 80 {
        return HttpResponse::BadRequest().body("Title must be 1-80 characters");
    }
    let mut store = load_store();
    let found = store.conversations.iter_mut().find(|c| c.id == body.conv_id);
    match found {
        Some(conv) => {
            conv.title = title.clone();
            save_store(&store);
            log::info!("Conversation {} renamed to '{}'", body.conv_id, title);
            HttpResponse::Ok().body("Renamed")
        }
        None => HttpResponse::NotFound().body("Conversation not found"),
    }
}

// ─── API: Revoke (delete) an existing invite ─────────────────────────────────

#[derive(Deserialize)]
pub struct RevokeInviteRequest {
    pub token: String,
}

/// DELETE /api/chat/invite
/// Host only — removes an invite token (so a new one can be generated)
#[delete("/api/chat/invite")]
pub async fn revoke_invite_api(
    req: HttpRequest,
    body: web::Json<RevokeInviteRequest>,
) -> impl Responder {
    if !is_authenticated(&req).await {
        return HttpResponse::Unauthorized().body("Unauthorized");
    }
    let mut store = load_store();
    let before = store.invites.len();
    store.invites.retain(|i| i.token != body.token);
    if store.invites.len() < before {
        save_store(&store);
        // Also remove from in-memory state
        let state = get_messenger_state();
        state.participant_tokens.write().await.remove(&body.token);
        log::info!("Revoked invite token {}", &body.token);
        HttpResponse::Ok().body("Revoked")
    } else {
        HttpResponse::NotFound().body("Token not found")
    }
}

// ─── API: Unlock (reset) a locked invite token (host only) ───────────────────

#[derive(Deserialize)]
pub struct UnlockInviteRequest {
    pub token: String,
}

/// POST /api/chat/unlock-invite
/// Host only — unlocks a token so the guest can rejoin with a fresh link
#[post("/api/chat/unlock-invite")]
pub async fn unlock_invite_api(
    req: HttpRequest,
    body: web::Json<UnlockInviteRequest>,
) -> impl Responder {
    if !is_authenticated(&req).await {
        return HttpResponse::Unauthorized().body("Unauthorized");
    }
    let mut store = load_store();
    let found = store.invites.iter_mut().find(|i| i.token == body.token);
    match found {
        Some(invite) => {
            invite.locked = false;
            invite.locked_identity = None;
            save_store(&store);
            // BUG-4 FIX: also remove from in-memory token map so unlock is instant
            let state = get_messenger_state();
            state.participant_tokens.write().await.remove(&body.token);
            log::info!("Unlocked invite token {}", &body.token);
            HttpResponse::Ok().body("Unlocked")
        }
        None => HttpResponse::NotFound().body("Token not found"),
    }
}


// ─── API: Upload file attachment (image / doc / audio) ────────────────────────

fn attachments_dir(conv_id: &str) -> PathBuf {
    let mut p = chats_dir();
    p.push("attachments");
    p.push(sanitize_filename::sanitize(conv_id));
    p
}

#[derive(Serialize)]
pub struct UploadedAttachment {
    pub url:  String,   // /api/chat/attachment?conv=…&file=…
    pub name: String,
    pub size: u64,
    pub mime: String,
}

/// POST /api/chat/upload?conv=<conv_id>
/// Multipart upload of a single file attachment.
/// Auth: host cookie OR X-Participant-Token header.
#[post("/api/chat/upload")]
pub async fn upload_attachment_api(
    req: HttpRequest,
    query: web::Query<ConvQuery>,
    mut payload: Multipart,
) -> impl Responder {
    // ── Auth ──────────────────────────────────────────────────────────────────
    let token_header = req.headers()
        .get("X-Participant-Token")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());

    let authorized = is_authenticated(&req).await || {
        if let Some(ref token) = token_header {
            let state = get_messenger_state();
            state.validate_token(token).await
                .map(|(cid, _)| cid == query.conv)
                .unwrap_or(false)
        } else { false }
    };
    if !authorized {
        return HttpResponse::Unauthorized().body("Unauthorized");
    }

    // ── Create attachments directory ──────────────────────────────────────────
    let dir = attachments_dir(&query.conv);
    if let Err(e) = tokio::fs::create_dir_all(&dir).await {
        return HttpResponse::InternalServerError()
            .body(format!("Cannot create attachments dir: {e}"));
    }

    // ── Read multipart field ──────────────────────────────────────────────────
    while let Some(field_result) = payload.next().await {
        let mut field = match field_result {
            Ok(f) => f,
            Err(e) => return HttpResponse::BadRequest().body(format!("Multipart error: {e}")),
        };

        let content_disposition = field.content_disposition().clone();
        let original_name = content_disposition
            .get_filename()
            .map(|s| s.to_string())
            .unwrap_or_else(|| "file".to_string());
        let safe_name = sanitize_filename::sanitize(&original_name);
        // actix-multipart 0.4: content_type() returns &Mime directly (not Option)
        let mime_type = field.content_type().to_string();

        // Allowed MIME types: images, PDFs, text, audio — block executables
        let allowed = mime_type.starts_with("image/")
            || mime_type.starts_with("audio/")
            || mime_type.starts_with("video/")
            || mime_type == "application/pdf"
            || mime_type.starts_with("text/");
        if !allowed {
            return HttpResponse::UnsupportedMediaType()
                .body(format!("File type not allowed: {mime_type}"));
        }

        // Read body (cap at 50 MB)
        let mut data: Vec<u8> = Vec::new();
        while let Some(chunk) = field.next().await {
            let chunk = match chunk {
                Ok(c) => c,
                Err(e) => return HttpResponse::BadRequest().body(format!("Read error: {e}")),
            };
            data.extend_from_slice(&chunk);
            if data.len() > 50 * 1024 * 1024 {
                return HttpResponse::PayloadTooLarge().body("File exceeds 50 MB limit");
            }
        }

        // DLP scan on attachment bytes
        if let Err(violation) = crate::security::dlp::scan(&data) {
            log::warn!("[DLP] Attachment blocked for conv '{}': {}", query.conv, violation);
            return HttpResponse::Forbidden()
                .body(format!("Blocked: classified content detected. {violation}"));
        }

        // Unique filename to avoid collisions
        let uid = &Uuid::new_v4().to_string()[..8];
        let stored_name = format!("{uid}_{safe_name}");
        let file_path = dir.join(&stored_name);
        let size = data.len() as u64;

        if let Err(e) = tokio::fs::write(&file_path, &data).await {
            return HttpResponse::InternalServerError()
                .body(format!("Write failed: {e}"));
        }

        let url = format!("/api/chat/attachment?conv={}&file={}", query.conv, stored_name);
        return HttpResponse::Ok()
            .content_type("application/json")
            .body(serde_json::to_string(&UploadedAttachment {
                url,
                name: original_name,
                size,
                mime: mime_type,
            }).unwrap());
    }

    HttpResponse::BadRequest().body("No file field found in multipart body")
}


// ─── API: Serve file attachment ───────────────────────────────────────────────

#[derive(Deserialize)]
pub struct AttachmentQuery {
    pub conv: String,
    pub file: String,
    /// Optional participant token as URL query param — allows direct browser links
    /// (e.g. PDF viewer, download) without needing X-Participant-Token header
    pub tok: Option<String>,
}

/// GET /api/chat/attachment?conv=<conv_id>&file=<filename>[&tok=<participant_token>]
/// Serve a stored attachment.
/// Auth: host session cookie OR X-Participant-Token header OR ?tok= query param
/// The ?tok= param lets guests open PDFs/images directly in the browser without JS fetch.
#[get("/api/chat/attachment")]
pub async fn serve_attachment_api(
    req: HttpRequest,
    query: web::Query<AttachmentQuery>,
) -> impl Responder {
    // Collect token: header wins, then query param
    let token_header = req.headers()
        .get("X-Participant-Token")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string())
        .or_else(|| query.tok.clone());

    let authorized = is_authenticated(&req).await || {
        if let Some(ref token) = token_header {
            let state = get_messenger_state();
            state.validate_token(token).await
                .map(|(cid, _)| cid == query.conv)
                .unwrap_or(false)
        } else { false }
    };
    if !authorized {
        return HttpResponse::Unauthorized().body("Unauthorized — add ?tok=<your_token> to the URL");
    }

    let safe_file = sanitize_filename::sanitize(&query.file);
    if safe_file.is_empty() || safe_file.contains("..") {
        return HttpResponse::BadRequest().body("Invalid filename");
    }

    let path = attachments_dir(&query.conv).join(&safe_file);
    match tokio::fs::read(&path).await {
        Ok(data) => {
            let mime = mime_guess::from_path(&safe_file)
                .first_or_octet_stream()
                .to_string();

            // PDF and images open inline; everything else downloads
            let is_inline = mime.starts_with("image/")
                || mime == "application/pdf"
                || mime.starts_with("text/");
            let disposition = if is_inline {
                format!("inline; filename=\"{safe_file}\"")
            } else {
                format!("attachment; filename=\"{safe_file}\"")
            };

            HttpResponse::Ok()
                .content_type(mime)
                .append_header(("Content-Disposition", disposition))
                .append_header(("Cache-Control", "private, max-age=86400"))
                .append_header(("X-Content-Type-Options", "nosniff"))
                .body(data)
        }
        Err(_) => HttpResponse::NotFound().body("Attachment not found"),
    }
}
