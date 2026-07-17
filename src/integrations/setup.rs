//! # ZTL First-Run Blind Setup — QR Pairing + Restart Telegram Notify
//!
//! ## Flow
//!
//! ### First run (never paired):
//! 1. ZTL generates a random `runtime_token` + `device_id`, saves to `~/.ztl/state.json`
//! 2. Serves `GET /setup` — localhost-only QR page
//! 3. Operator opens browser -> scans QR with ZTL-Commander
//! 4. Commander calls `POST /api/setup/confirm` -> state.json: paired=true
//! 5. Admin login `/login` now accessible
//!
//! ### Every restart (already paired):
//! 1. Tunnel URL established
//! 2. `send_telegram_online_notify(url)` -> Telegram message with access link

use actix_web::{get, post, web, HttpRequest, HttpResponse};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use log::{info, warn};

// ── State file ────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairingState {
    /// Whether ZTL-Commander has completed the initial QR pairing
    pub paired: bool,
    /// Runtime token generated on first start — sent in QR, used by Commander
    pub runtime_token: String,
    /// Unique device identifier
    pub device_id: String,
}

impl Default for PairingState {
    fn default() -> Self {
        use rand::RngCore;
        let mut rng = rand::thread_rng();
        let mut token_bytes = [0u8; 32];
        rng.fill_bytes(&mut token_bytes);
        let runtime_token = token_bytes.iter().map(|b| format!("{:02x}", b)).collect::<String>();
        let device_id = uuid::Uuid::new_v4().to_string();
        PairingState { paired: false, runtime_token, device_id }
    }
}

fn state_path() -> PathBuf {
    let base = if cfg!(target_os = "windows") {
        std::env::var("APPDATA").map(PathBuf::from).unwrap_or_else(|_| PathBuf::from("."))
    } else {
        std::env::var("HOME").map(|h| PathBuf::from(h).join(".ztl")).unwrap_or_else(|_| PathBuf::from(".ztl"))
    };
    if cfg!(target_os = "windows") { base.join("ztl").join("state.json") } else { base.join("state.json") }
}

pub fn load_or_create_state() -> PairingState {
    let path = state_path();
    if path.exists() {
        if let Ok(raw) = std::fs::read_to_string(&path) {
            if let Ok(state) = serde_json::from_str::<PairingState>(&raw) {
                return state;
            }
        }
    }
    let state = PairingState::default();
    save_state(&state);
    state
}

pub fn save_state(state: &PairingState) {
    let path = state_path();
    if let Some(p) = path.parent() { let _ = std::fs::create_dir_all(p); }
    if let Ok(json) = serde_json::to_string_pretty(state) {
        if let Err(e) = std::fs::write(&path, json) { warn!("[SETUP] write state: {}", e); }
    }
}

pub fn is_paired() -> bool {
    load_or_create_state().paired
}

// ── QR Generation ─────────────────────────────────────────────────────────────

pub fn generate_qr_svg(server_url: &str, state: &PairingState) -> String {
    use qrcode::render::svg;
    let payload = serde_json::json!({
        "type": "ztl-pair",
        "url": server_url,
        "token": state.runtime_token,
        "device_id": state.device_id,
    });
    let payload_str = serde_json::to_string(&payload).unwrap_or_default();
    match qrcode::QrCode::new(payload_str.as_bytes()) {
        Ok(code) => code.render::<svg::Color>().min_dimensions(300, 300).build(),
        Err(e) => {
            warn!("[SETUP] QR gen failed: {}", e);
            format!("<svg xmlns='http://www.w3.org/2000/svg' width='300' height='80'><text x='10' y='40' font-size='12'>QR error: {}</text></svg>", e)
        }
    }
}

// ── Localhost guard ────────────────────────────────────────────────────────────

fn is_localhost(req: &HttpRequest) -> bool {
    let peer = req.connection_info().peer_addr().unwrap_or("").to_string();
    peer.starts_with("127.") || peer.starts_with("[::1]") || peer == "::1"
}

fn localhost_deny() -> HttpResponse {
    HttpResponse::Forbidden().content_type("text/plain").body("Setup is localhost-only.")
}

// ── Shared state ──────────────────────────────────────────────────────────────

#[derive(Clone)]
pub struct SetupState {
    pub pairing: PairingState,
    pub local_url: String,
}

// ── Handlers ──────────────────────────────────────────────────────────────────

#[get("/setup")]
pub async fn setup_page(req: HttpRequest, data: web::Data<SetupState>) -> HttpResponse {
    if !is_localhost(&req) { return localhost_deny(); }
    let state = &data.pairing;
    let svg = generate_qr_svg(&data.local_url, state);
    let html = format!(r###"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8"/>
  <title>ZTL — Pair Commander</title>
  <style>
    :root{{--bg:#0d0d0f;--card:#16161a;--accent:#7f5af0;--accent2:#2cb67d;--text:#fffffe;--sub:#94a1b2}}
    *{{box-sizing:border-box;margin:0;padding:0}}
    body{{background:var(--bg);color:var(--text);font-family:'Segoe UI',system-ui,sans-serif;min-height:100vh;display:flex;align-items:center;justify-content:center}}
    .card{{background:var(--card);border:1px solid rgba(127,90,240,.3);border-radius:20px;padding:48px 40px;max-width:480px;width:100%;text-align:center;box-shadow:0 0 60px rgba(127,90,240,.15)}}
    .logo{{font-size:2.2rem;font-weight:800;background:linear-gradient(135deg,var(--accent),var(--accent2));-webkit-background-clip:text;-webkit-text-fill-color:transparent;background-clip:text;margin-bottom:8px}}
    .sub{{color:var(--sub);font-size:.9rem;margin-bottom:36px}}
    .qr{{background:#fff;border-radius:16px;padding:20px;display:inline-block;margin-bottom:32px;box-shadow:0 0 30px rgba(127,90,240,.25)}}
    .qr svg{{display:block;width:220px;height:220px}}
    .steps{{text-align:left;background:rgba(127,90,240,.08);border:1px solid rgba(127,90,240,.2);border-radius:12px;padding:20px 24px;margin-bottom:28px}}
    .steps h3{{font-size:.85rem;text-transform:uppercase;letter-spacing:1px;color:var(--accent);margin-bottom:12px}}
    .steps ol{{padding-left:18px;color:var(--sub);font-size:.88rem;line-height:1.9}}
    .steps li strong{{color:var(--text)}}
    .tok{{background:rgba(0,0,0,.3);border:1px solid rgba(255,255,255,.1);border-radius:8px;padding:10px 14px;font-family:monospace;font-size:.75rem;color:var(--accent2);word-break:break-all;margin-bottom:20px}}
    @keyframes pulse{{0%,100%{{opacity:1}}50%{{opacity:.4}}}}
    .dot{{width:8px;height:8px;border-radius:50%;background:var(--accent);animation:pulse 1.5s infinite;display:inline-block;margin-right:6px}}
    .badge{{display:inline-flex;align-items:center;gap:6px;background:rgba(44,182,125,.15);border:1px solid rgba(44,182,125,.4);border-radius:20px;padding:6px 14px;font-size:.8rem;color:var(--accent2)}}
  </style>
</head>
<body>
<div class="card">
  <div class="logo">ZTL</div>
  <div class="sub">First-run setup — pair your Commander</div>
  <div class="qr">{SVG}</div>
  <div class="steps">
    <h3>How to pair</h3>
    <ol>
      <li>Open <strong>ZTL Commander</strong> on your device</li>
      <li>Go to <strong>Settings &rarr; Add Server</strong></li>
      <li>Tap <strong>Scan QR</strong> and point at this code</li>
      <li>Commander connects &mdash; this page auto-redirects</li>
    </ol>
  </div>
  <div class="tok">Token (first 16): {TOK}</div>
  <div class="badge"><span class="dot"></span> Waiting for Commander...</div>
</div>
<script>
let t=setInterval(async()=>{{
  try{{
    const r=await fetch('/api/setup/status');
    if(r.ok){{const d=await r.json();if(d.paired){{clearInterval(t);location.replace('/login');}}}}
  }}catch(_){{}}
}},2000);
</script>
</body>
</html>"###,
        SVG = svg,
        TOK = &state.runtime_token[..16],
    );
    HttpResponse::Ok().content_type("text/html; charset=utf-8").body(html)
}

#[get("/setup/qr.svg")]
pub async fn setup_qr_svg(req: HttpRequest, data: web::Data<SetupState>) -> HttpResponse {
    if !is_localhost(&req) { return localhost_deny(); }
    let svg = generate_qr_svg(&data.local_url, &data.pairing);
    HttpResponse::Ok().content_type("image/svg+xml").body(svg)
}

#[derive(Deserialize)]
pub struct ConfirmBody {
    pub token: String,
    pub device_id: String,
}

#[post("/api/setup/confirm")]
pub async fn setup_confirm(
    req: HttpRequest,
    data: web::Data<SetupState>,
    body: web::Json<ConfirmBody>,
) -> HttpResponse {
    if !is_localhost(&req) { return localhost_deny(); }
    if body.token != data.pairing.runtime_token {
        return HttpResponse::Unauthorized().json(serde_json::json!({"ok":false,"error":"bad token"}));
    }
    let mut state = data.pairing.clone();
    state.paired = true;
    save_state(&state);
    info!("[SETUP] Paired! device={}", body.device_id);
    HttpResponse::Ok().json(serde_json::json!({"ok":true}))
}

#[get("/api/setup/status")]
pub async fn setup_status(req: HttpRequest, data: web::Data<SetupState>) -> HttpResponse {
    if !is_localhost(&req) { return localhost_deny(); }
    let state = &data.pairing;
    // Returns paired status + credentials so Commander can auto-fill on first-run.
    // This endpoint is localhost-only — safe to expose runtime_token here.
    HttpResponse::Ok().json(serde_json::json!({
        "paired":    state.paired,
        "token":     state.runtime_token,
        "device_id": state.device_id,
    }))
}

// ── Telegram Restart Notify ───────────────────────────────────────────────────

/// Send Telegram message on every restart (when already paired) with the tunnel URL.
pub async fn send_telegram_online_notify(tunnel_url: &str, config: &crate::core::config::Config) {
    let bot_token = &config.t1;
    let chat_id = &config.c1;
    if bot_token.is_empty() || chat_id.is_empty() {
        warn!("[SETUP] Telegram notify skipped — bot token/chat empty");
        return;
    }
    let state = load_or_create_state();
    let text = format!(
        "🟢 *ZTL Online*\n\
        ├ URL: `{url}`\n\
        ├ Device: `{dev}`\n\
        └ Token: `{tok}`\n\n\
        Open ZTL Commander → connect to the URL above.",
        url = tunnel_url,
        dev = &state.device_id[..8],
        tok = &state.runtime_token[..16],
    );
    let api_url = format!("{base}bot{token}/sendMessage",
        base = config.telegram_base_url(), token = bot_token);
    let client = reqwest::Client::builder()
        .use_rustls_tls()
        .timeout(std::time::Duration::from_secs(15))
        .build()
        .unwrap_or_else(|_| reqwest::Client::new());
    match client.post(&api_url)
        .json(&serde_json::json!({
            "chat_id": chat_id, "text": text,
            "parse_mode": "Markdown", "disable_web_page_preview": true
        }))
        .send().await
    {
        Ok(r) if r.status().is_success() => info!("[SETUP] Telegram notify sent: {}", tunnel_url),
        Ok(r) => warn!("[SETUP] Telegram HTTP {}", r.status()),
        Err(e) => warn!("[SETUP] Telegram notify error: {}", e),
    }
}