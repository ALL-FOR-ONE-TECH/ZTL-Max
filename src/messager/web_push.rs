/// Web Push / VAPID implementation for ZTL.
///
/// Flow:
///   1. On first run, generate a VAPID EC P-256 keypair and persist it to disk.
///   2. Expose GET /api/chat/vapid-public-key → returns urlbase64 public key.
///   3. Guest browser subscribes, POSTs subscription JSON to
///      POST /api/chat/push-subscribe?tok=<invite_token>.
///   4. Subscription is saved alongside the invite in participants.json.
///   5. When ngrok restarts and set_tunnel_url() is called,
///      republish_all_invite_tokens() sends a Web Push to every stored subscription
///      with the new join URL — browser shows a notification even if tab is closed.

use std::path::PathBuf;
use serde::{Deserialize, Serialize};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};

// ─── VAPID key persistence ───────────────────────────────────────────────────

fn vapid_key_file() -> PathBuf {
    let mut p = super::chats_dir();
    p.push(".vapid_keys.json");
    p
}

#[derive(Serialize, Deserialize, Clone)]
pub struct VapidKeys {
    /// PKCS#8 DER, base64url-encoded (private key)
    pub private_key_b64: String,
    /// Uncompressed P-256 public key (65 bytes: 0x04 + X + Y), base64url-encoded
    pub public_key_b64: String,
}

impl VapidKeys {
    /// Load from disk, or generate + persist a new pair.
    pub fn load_or_create() -> anyhow::Result<Self> {
        let path = vapid_key_file();
        if path.exists() {
            if let Ok(data) = std::fs::read_to_string(&path) {
                if let Ok(keys) = serde_json::from_str::<VapidKeys>(&data) {
                    return Ok(keys);
                }
            }
        }
        let keys = Self::generate()?;
        let _ = std::fs::create_dir_all(super::chats_dir());
        let _ = std::fs::write(&path, serde_json::to_string_pretty(&keys)?);
        log::info!("VAPID: generated new keypair → {}", path.display());
        Ok(keys)
    }

    fn generate() -> anyhow::Result<Self> {
        use p256::ecdsa::SigningKey;
        use p256::elliptic_curve::sec1::ToEncodedPoint;

        let mut rng = rand::thread_rng();
        let signing_key = SigningKey::random(&mut rng);
        let verifying_key = signing_key.verifying_key();

        // Serialize private scalar as big-endian 32 bytes
        let private_bytes = signing_key.to_bytes();
        let private_key_b64 = URL_SAFE_NO_PAD.encode(&private_bytes);

        // Uncompressed public key: 0x04 || X || Y  (65 bytes)
        let public_point = verifying_key.to_encoded_point(false);
        let public_key_b64 = URL_SAFE_NO_PAD.encode(public_point.as_bytes());

        Ok(VapidKeys { private_key_b64, public_key_b64 })
    }
}

// ─── Push subscription structure (matches browser PushSubscription JSON) ─────

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct PushSubscription {
    pub endpoint: String,
    pub keys: PushSubscriptionKeys,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct PushSubscriptionKeys {
    /// P-256 DH public key (base64url)
    pub p256dh: String,
    /// Authentication secret (base64url)
    pub auth: String,
}

// ─── Storage: load/save push subscriptions alongside participants.json ────────

fn push_subs_file() -> PathBuf {
    let mut p = super::chats_dir();
    p.push("push_subscriptions.json");
    p
}

#[derive(Serialize, Deserialize, Default)]
struct PushStore {
    /// invite_token → list of push subscriptions for that guest
    subscriptions: std::collections::HashMap<String, Vec<PushSubscription>>,
}

fn load_push_store() -> PushStore {
    let path = push_subs_file();
    if let Ok(data) = std::fs::read_to_string(&path) {
        serde_json::from_str(&data).unwrap_or_default()
    } else {
        PushStore::default()
    }
}

fn save_push_store(store: &PushStore) {
    let path = push_subs_file();
    let _ = std::fs::create_dir_all(super::chats_dir());
    if let Ok(json) = serde_json::to_string_pretty(store) {
        let _ = std::fs::write(path, json);
    }
}

/// Save (or update) a push subscription for a given invite token.
pub fn save_subscription(invite_token: &str, sub: PushSubscription) {
    let mut store = load_push_store();
    let entry = store.subscriptions.entry(invite_token.to_string()).or_default();
    // Deduplicate by endpoint
    if !entry.iter().any(|s| s.endpoint == sub.endpoint) {
        entry.push(sub);
    }
    save_push_store(&store);
}

/// Get all subscriptions for a given invite token.
pub fn get_subscriptions(invite_token: &str) -> Vec<PushSubscription> {
    load_push_store()
        .subscriptions
        .get(invite_token)
        .cloned()
        .unwrap_or_default()
}

/// Remove a single subscription endpoint (called when push returns 410/404)
pub fn remove_subscription(invite_token: &str, endpoint: &str) {
    let mut store = load_push_store();
    if let Some(subs) = store.subscriptions.get_mut(invite_token) {
        subs.retain(|s| s.endpoint != endpoint);
    }
    save_push_store(&store);
    log::info!("WebPush: removed expired subscription for token {}", invite_token);
}

/// Get all subscriptions across all tokens, with their token.
pub fn get_all_subscriptions() -> Vec<(String, PushSubscription)> {
    let store = load_push_store();
    store.subscriptions.into_iter()
        .flat_map(|(token, subs)| subs.into_iter().map(move |s| (token.clone(), s)))
        .collect()
}

// ─── Sending a Web Push notification (RFC 8030 + RFC 8188 / VAPID) ───────────
//
// We implement this manually using reqwest + ring/p256 so we don't need
// to pull in the full `web-push` crate (which brings in hyper conflicts).
// Algorithm: aes128gcm content encoding as per RFC 8188.
//
// For simplicity in this implementation we send a minimal push with
// just the notification data as the body, encrypted with ECDH+HKDF+AES-GCM.

// ─── Shared HTTP client (PERF-2 FIX: one pool for all pushes) ───────────────

use std::sync::OnceLock as HttpClientLock;
static PUSH_HTTP_CLIENT: HttpClientLock<reqwest::Client> = HttpClientLock::new();

fn get_push_client() -> &'static reqwest::Client {
    PUSH_HTTP_CLIENT.get_or_init(|| {
        reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(15))
            .build()
            .expect("Failed to build push HTTP client")
    })
}

/// Send a Web Push notification to a single subscription.
/// payload is the plaintext JSON/text to deliver (max ~3800 bytes).
/// Returns the endpoint string if the subscription should be removed (expired).
pub async fn send_web_push(
    subscription: &PushSubscription,
    payload: &str,
    vapid_keys: &VapidKeys,
) -> anyhow::Result<()> {
    use p256::ecdsa::{SigningKey, signature::Signer};

    let client = get_push_client();

    // ── Parse endpoint host for VAPID audience ──
    let endpoint_url = reqwest::Url::parse(&subscription.endpoint)?;
    let audience = format!("{}://{}", endpoint_url.scheme(), endpoint_url.host_str().unwrap_or(""));

    // ── Build VAPID JWT ──
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let exp = now + 12 * 3600; // 12 hours

    let header = URL_SAFE_NO_PAD.encode(r#"{"typ":"JWT","alg":"ES256"}"#.as_bytes());
    let claims = URL_SAFE_NO_PAD.encode(
        format!(r#"{{"aud":"{}","exp":{},"sub":"mailto:ztl@localhost"}}"#, audience, exp).as_bytes()
    );
    let signing_input = format!("{}.{}", header, claims);

    // Load private key
    let private_bytes = URL_SAFE_NO_PAD.decode(&vapid_keys.private_key_b64)?;
    let private_bytes_arr: [u8; 32] = private_bytes.try_into()
        .map_err(|_| anyhow::anyhow!("Invalid private key length"))?;
    let signing_key = SigningKey::from_bytes((&private_bytes_arr).into())?;
    
    let signature: p256::ecdsa::Signature = signing_key.sign(signing_input.as_bytes());
    let sig_bytes = signature.to_bytes();
    let sig_b64 = URL_SAFE_NO_PAD.encode(&sig_bytes);

    let jwt = format!("{}.{}", signing_input, sig_b64);
    let vapid_pub_b64 = &vapid_keys.public_key_b64;
    let auth_header = format!("vapid t={},k={}", jwt, vapid_pub_b64);

    // ── Encrypt payload (aes128gcm) ──
    let encrypted_body = encrypt_payload(subscription, payload.as_bytes())?;

    // ── POST to push endpoint ──
    let resp = client.post(&subscription.endpoint)
        .header("Authorization", &auth_header)
        .header("Content-Type", "application/octet-stream")
        .header("Content-Encoding", "aes128gcm")
        .header("TTL", "86400")
        .body(encrypted_body)
        .send()
        .await?;

    let status = resp.status();
    if status.is_success() || status.as_u16() == 201 {
        log::info!("WebPush: delivered to {}", &subscription.endpoint[..subscription.endpoint.len().min(60)]);
        Ok(())
    } else if status.as_u16() == 410 || status.as_u16() == 404 {
        // BUG-2 FIX: subscription expired — caller should remove it
        log::warn!("WebPush: subscription expired ({}), marking for removal", status);
        Err(anyhow::anyhow!("EXPIRED"))
    } else {
        let body = resp.text().await.unwrap_or_default();
        log::warn!("WebPush: unexpected status {} — {}", status, &body[..body.len().min(200)]);
        Err(anyhow::anyhow!("Push failed: {}", status))
    }
}

// ─── aes128gcm payload encryption (RFC 8188) ─────────────────────────────────

fn encrypt_payload(sub: &PushSubscription, plaintext: &[u8]) -> anyhow::Result<Vec<u8>> {
    use p256::ecdh::EphemeralSecret;
    use p256::PublicKey;
    use p256::elliptic_curve::sec1::ToEncodedPoint;

    // Decode subscriber keys
    let sub_key_bytes = URL_SAFE_NO_PAD.decode(&sub.keys.p256dh)?;
    let auth_secret = URL_SAFE_NO_PAD.decode(&sub.keys.auth)?;

    let sub_pub_key = PublicKey::from_sec1_bytes(&sub_key_bytes)?;

    // Generate ephemeral sender key pair
    let mut rng = rand::thread_rng();
    let sender_secret = EphemeralSecret::random(&mut rng);
    let sender_pub_key = p256::PublicKey::from(&sender_secret);
    let sender_pub_bytes = sender_pub_key.to_encoded_point(false);
    let sender_pub_slice = sender_pub_bytes.as_bytes(); // 65 bytes

    // ECDH shared secret
    let shared_secret = sender_secret.diffie_hellman(&sub_pub_key);
    let shared_secret_bytes = shared_secret.raw_secret_bytes();

    // Generate 16-byte salt
    let mut salt = [0u8; 16];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut salt);

    // HKDF to derive content encryption key + nonce
    // As per RFC 8291 (Web Push encryption):
    //   auth_info = "WebPush: info\x00" || sub_pub || sender_pub
    //   PRK_key = HKDF-Extract(auth_secret, shared_secret) with "auth_info"
    //   IKM = HKDF-Expand(PRK_key, "Content-Encoding: auth\x00", 32)
    //   PRK = HKDF-Extract(salt, IKM)
    //   CEK = HKDF-Expand(PRK, "Content-Encoding: aes128gcm\x00", 16)
    //   nonce = HKDF-Expand(PRK, "Content-Encoding: nonce\x00", 12)

    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    type HmacSha256 = Hmac<Sha256>;

    let auth_info: Vec<u8> = {
        let mut v = b"WebPush: info\x00".to_vec();
        v.extend_from_slice(&sub_key_bytes);
        v.extend_from_slice(sender_pub_slice);
        v
    };

    // PRK_key = HKDF-Extract(salt=auth_secret, ikm=shared_secret)
    let mut prk_key_mac = <HmacSha256 as hmac::Mac>::new_from_slice(&auth_secret)?;
    prk_key_mac.update(shared_secret_bytes);
    let prk_key = prk_key_mac.finalize().into_bytes();

    // IKM = HKDF-Expand(PRK_key, info=auth_info, L=32)
    let ikm = hkdf_expand(&prk_key, &auth_info, 32)?;

    // PRK = HKDF-Extract(salt=salt, ikm=IKM)
    let mut prk_mac = <HmacSha256 as hmac::Mac>::new_from_slice(&salt)?;
    prk_mac.update(&ikm);
    let prk = prk_mac.finalize().into_bytes();

    // CEK = HKDF-Expand(PRK, "Content-Encoding: aes128gcm\x00", 16)
    let cek_info = b"Content-Encoding: aes128gcm\x00";
    let cek = hkdf_expand(&prk, cek_info, 16)?;

    // nonce = HKDF-Expand(PRK, "Content-Encoding: nonce\x00", 12)
    let nonce_info = b"Content-Encoding: nonce\x00";
    let nonce_bytes = hkdf_expand(&prk, nonce_info, 12)?;

    // Encrypt with AES-128-GCM
    use aes_gcm::{Aes128Gcm, KeyInit, aead::{Aead, Nonce}};
    let cipher = Aes128Gcm::new_from_slice(&cek)
        .map_err(|e| anyhow::anyhow!("AES key init: {}", e))?;
    let nonce = Nonce::<Aes128Gcm>::from_slice(&nonce_bytes);

    // Padding: add \x02 (last-record delimiter) per RFC 8188
    let mut padded = plaintext.to_vec();
    padded.push(0x02); // delimiter for last record

    let ciphertext = cipher.encrypt(nonce, padded.as_slice())
        .map_err(|e| anyhow::anyhow!("AES-GCM encrypt: {}", e))?;

    // Build aes128gcm content-coding header (RFC 8188 §2.1):
    //   salt (16) || rs (4, big-endian u32) || idlen (1) || keyid (sender_pub, 65 bytes) || ciphertext
    let rs: u32 = 4096; // record size
    let mut output = Vec::with_capacity(16 + 4 + 1 + 65 + ciphertext.len());
    output.extend_from_slice(&salt);
    output.extend_from_slice(&rs.to_be_bytes());
    output.push(65u8); // keyid length = 65 (uncompressed P-256)
    output.extend_from_slice(sender_pub_slice);
    output.extend_from_slice(&ciphertext);

    Ok(output)
}

fn hkdf_expand(prk: &[u8], info: &[u8], length: usize) -> anyhow::Result<Vec<u8>> {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    type HmacSha256 = Hmac<Sha256>;

    let mut output = Vec::new();
    let mut counter = 1u8;
    let mut prev: Vec<u8> = Vec::new();

    while output.len() < length {
        let mut mac = <HmacSha256 as Mac>::new_from_slice(prk)?;
        mac.update(&prev);
        mac.update(info);
        mac.update(&[counter]);
        let block = mac.finalize().into_bytes();
        output.extend_from_slice(&block);
        prev = block.to_vec();
        counter += 1;
    }
    output.truncate(length);
    Ok(output)
}

// ─── VAPID global singleton ────────────────────────────────────────────────

use std::sync::OnceLock;
static VAPID_KEYS: OnceLock<VapidKeys> = OnceLock::new();

pub fn get_or_init_vapid() -> &'static VapidKeys {
    VAPID_KEYS.get_or_init(|| {
        VapidKeys::load_or_create().expect("Failed to init VAPID keys")
    })
}
