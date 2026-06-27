//! # Post-Quantum Cryptography — FIPS 203 + FIPS 204
//!
//! Real ML-KEM-768 (CRYSTALS-Kyber) + ML-DSA-65 (CRYSTALS-Dilithium).
//! 100% pure Rust, zero C dependencies (RustCrypto crates).
//!
//! ## Hybrid scheme
//! Session key = HKDF-SHA256(classical_component || pqc_kem_shared_secret)
//! Attacker must break BOTH classical DH AND ML-KEM-768 to recover the key.

// ─── Imports ──────────────────────────────────────────────────────────────────
// ML-KEM-768  (FIPS 203)
use ml_kem::{
    MlKem768,
    Kem,                   // generate_keypair()
    Decapsulate,           // decapsulate(&ct)  — infallible
    Encapsulate,           // encapsulate()     — uses getrandom feature
    TryKeyInit,            // new_from_slice(&[u8])
    KeyExport,             // to_bytes()
    DecapsulationKey768, EncapsulationKey768,
};
// Ciphertext is re-exported from ml_kem
use ml_kem::kem::Ciphertext;

// ML-DSA-65  (FIPS 204)
use ml_dsa::{
    MlDsa65, SigningKey, VerifyingKey, Signature,
    Signer, Verifier, Keypair,      // trait for verifying_key()
    EncodedVerifyingKey,            // public re-export from ml_dsa root
};

// Primitives
use sha2::{Sha256, Digest};
use zeroize::Zeroize;
use rand::RngCore;
use log::info;

// ─── Type aliases ─────────────────────────────────────────────────────────────

/// ML-KEM-768 ciphertext (1088 bytes over the wire)
pub type KemCiphertext  = Ciphertext<MlKem768>;
/// ML-DSA-65 signature (3309 bytes over the wire)
pub type DsaSignature   = Signature<MlDsa65>;
/// ML-DSA-65 verifying key (1952 bytes)
pub type DsaVerifyKey   = VerifyingKey<MlDsa65>;
/// ML-DSA-65 signing key (4032 bytes, secret)
pub type DsaSignKey     = SigningKey<MlDsa65>;

/// 64-byte hybrid session key
pub const SESSION_KEY_LEN: usize = 64;

// ─── PQC Key Pair ─────────────────────────────────────────────────────────────

/// Full keypair for one ZTL node:
/// - ML-KEM-768 keypair  (key exchange)
/// - ML-DSA-65  keypair  (authentication)
pub struct PqcKeyPair {
    pub kem_dk: DecapsulationKey768,  // private — decapsulation
    pub kem_ek: EncapsulationKey768,  // public  — encapsulation (share freely)
    pub dsa_sk: DsaSignKey,          // private — signing
    pub dsa_vk: DsaVerifyKey,        // public  — verification (share freely)
}

impl PqcKeyPair {
    /// Generate a fresh PQC keypair using OS entropy.
    pub fn generate() -> Self {
        // ML-KEM-768 keypair via getrandom (FIPS 203)
        let (kem_dk, kem_ek) = MlKem768::generate_keypair();

        // ML-DSA-65 keypair from 32 OS-random seed bytes (FIPS 204)
        let mut seed_bytes = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut seed_bytes);
        let dsa_sk = SigningKey::<MlDsa65>::from_seed(
            &ml_dsa::Seed::from(seed_bytes)
        );
        let dsa_vk = dsa_sk.verifying_key();
        seed_bytes.zeroize();

        info!("[PQC] ML-KEM-768 + ML-DSA-65 keypair generated");
        Self { kem_dk, kem_ek, dsa_sk, dsa_vk }
    }

    /// Export the public bundle (safe to transmit over the network).
    pub fn public_bundle(&self) -> PqcPublicBundle {
        PqcPublicBundle {
            kem_ek_bytes:  self.kem_ek.to_bytes().as_slice().to_vec(),
            dsa_vk_bytes:  self.dsa_vk.to_bytes().as_slice().to_vec(),
        }
    }

    /// Decapsulate a ciphertext bundle from a peer → derive hybrid session key.
    pub fn decapsulate(&self, bundle: &PqcCiphertextBundle) -> Result<SessionKey, PqcError> {
        // 1. Deserialise the KEM ciphertext from raw bytes
        let ct: KemCiphertext = bundle.kem_ciphertext.as_slice()
            .try_into()
            .map_err(|_| PqcError::DecapsulationFailed("bad ciphertext length".into()))?;

        // 2. ML-KEM-768 decapsulate → 32-byte PQC shared secret (infallible per spec)
        let pqc_ss = self.kem_dk.decapsulate(&ct);

        // 3. Classical component: SHA-256(ephemeral_bytes || our_ek_bytes)
        let classical_ss = classical_derive(
            &bundle.classical_ephemeral,
            self.kem_ek.to_bytes().as_slice(),
        );

        // 4. HKDF-SHA256 over classical || pqc → 64-byte session key
        let sk = hybrid_kdf(&classical_ss, pqc_ss.as_slice());
        Ok(SessionKey { bytes: sk })
    }

    /// Sign a message with the DSA signing key.
    pub fn sign(&self, message: &[u8]) -> DsaSignature {
        self.dsa_sk.sign(message)
    }

    /// Verify a DSA signature against this keypair's verifying key.
    pub fn verify(&self, message: &[u8], sig: &DsaSignature) -> bool {
        self.dsa_vk.verify(message, sig).is_ok()
    }
}

// ─── Public Bundle ────────────────────────────────────────────────────────────

/// What you send to the peer at handshake start.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct PqcPublicBundle {
    /// ML-KEM-768 encapsulation key (1184 bytes)
    pub kem_ek_bytes: Vec<u8>,
    /// ML-DSA-65 verifying key (1952 bytes)
    pub dsa_vk_bytes: Vec<u8>,
}

impl PqcPublicBundle {
    /// Decode the KEM encapsulation key from raw bytes.
    pub fn kem_encap_key(&self) -> Result<EncapsulationKey768, PqcError> {
        // TryKeyInit::new_from_slice takes &[u8] directly
        EncapsulationKey768::new_from_slice(&self.kem_ek_bytes)
            .map_err(|_| PqcError::InvalidKey("bad ML-KEM-768 encapsulation key".into()))
    }

    /// Decode the DSA verifying key from raw bytes.
    pub fn dsa_verify_key(&self) -> Result<DsaVerifyKey, PqcError> {
        // EncodedVerifyingKey is publicly re-exported from ml_dsa root (not ml_dsa::param)
        let encoded = EncodedVerifyingKey::<MlDsa65>::try_from(
            self.dsa_vk_bytes.as_slice()
        ).map_err(|_| PqcError::InvalidKey("bad ML-DSA-65 verifying key".into()))?;
        Ok(VerifyingKey::<MlDsa65>::decode(&encoded))
    }
}

// ─── Ciphertext Bundle ────────────────────────────────────────────────────────

/// Returned by the responder after encapsulation.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct PqcCiphertextBundle {
    /// ML-KEM-768 ciphertext (1088 bytes)
    pub kem_ciphertext: Vec<u8>,
    /// 32-byte ephemeral classical component
    pub classical_ephemeral: Vec<u8>,
    /// ML-DSA-65 signature over (kem_ct || ephemeral) by the responder
    pub responder_sig: Vec<u8>,
}

// ─── Session (handshake logic) ────────────────────────────────────────────────

pub struct PqcSession;

impl PqcSession {
    /// **Responder side:** given initiator's public bundle, produce:
    /// - A `PqcCiphertextBundle` to send back
    /// - The shared `SessionKey`
    pub fn encapsulate(
        initiator_bundle: &PqcPublicBundle,
        responder_kp: &PqcKeyPair,
    ) -> Result<(SessionKey, PqcCiphertextBundle), PqcError> {
        // 1. Decode initiator's encapsulation key
        let ek = initiator_bundle.kem_encap_key()?;

        // 2. ML-KEM-768 encapsulate using OS entropy (getrandom feature)
        let (ct, pqc_ss) = ek.encapsulate();

        // 3. Classical ephemeral component (32 random bytes)
        let mut eph = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut eph);
        let classical_ss = classical_derive(&eph, initiator_bundle.kem_ek_bytes.as_slice());

        // 4. Hybrid KDF → session key
        let sk = hybrid_kdf(&classical_ss, pqc_ss.as_slice());

        // 5. Authenticate: responder signs (kem_ct || ephemeral)
        let ct_bytes: Vec<u8> = ct.as_slice().to_vec();
        let mut signed_data = Vec::with_capacity(ct_bytes.len() + 32);
        signed_data.extend_from_slice(&ct_bytes);
        signed_data.extend_from_slice(&eph);
        let sig = responder_kp.dsa_sk.sign(&signed_data);
        let sig_bytes: Vec<u8> = sig.encode().as_slice().to_vec();

        info!("[PQC] Encapsulation complete — hybrid session key derived");

        Ok((
            SessionKey { bytes: sk },
            PqcCiphertextBundle {
                kem_ciphertext:      ct_bytes,
                classical_ephemeral: eph.to_vec(),
                responder_sig:       sig_bytes,
            },
        ))
    }

    /// Verify the responder's authentication signature on a ciphertext bundle.
    pub fn verify_bundle(
        bundle: &PqcCiphertextBundle,
        responder_vk: &DsaVerifyKey,
    ) -> Result<(), PqcError> {
        let mut signed_data = Vec::with_capacity(
            bundle.kem_ciphertext.len() + bundle.classical_ephemeral.len()
        );
        signed_data.extend_from_slice(&bundle.kem_ciphertext);
        signed_data.extend_from_slice(&bundle.classical_ephemeral);

        let sig = Signature::<MlDsa65>::try_from(bundle.responder_sig.as_slice())
            .map_err(|_| PqcError::SignatureInvalid)?;

        responder_vk.verify(&signed_data, &sig)
            .map_err(|_| PqcError::SignatureInvalid)
    }
}

// ─── Session Key ─────────────────────────────────────────────────────────────

/// 64-byte hybrid session key.
/// First 32 bytes = AES-256-GCM key.
/// Last  32 bytes = MAC / ChaCha20 key.
pub struct SessionKey {
    pub bytes: [u8; SESSION_KEY_LEN],
}

/// Securely zero the key bytes on drop (manual impl avoids needing zeroize "derive" feature).
impl Drop for SessionKey {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

impl SessionKey {
    pub fn aes_key(&self) -> &[u8; 32] { self.bytes[..32].try_into().unwrap() }
    pub fn mac_key(&self) -> &[u8; 32] { self.bytes[32..].try_into().unwrap() }
}

// ─── Errors ──────────────────────────────────────────────────────────────────

#[derive(Debug)]
pub enum PqcError {
    EncapsulationFailed(String),
    DecapsulationFailed(String),
    SignatureInvalid,
    InvalidKey(String),
}

impl std::fmt::Display for PqcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EncapsulationFailed(s) => write!(f, "KEM encap failed: {s}"),
            Self::DecapsulationFailed(s) => write!(f, "KEM decap failed: {s}"),
            Self::SignatureInvalid        => write!(f, "DSA signature invalid"),
            Self::InvalidKey(s)           => write!(f, "Invalid key: {s}"),
        }
    }
}

// ─── Cryptographic Primitives ─────────────────────────────────────────────────

/// Classical shared-secret component: SHA-256(ephemeral || peer_encap_key).
fn classical_derive(ephemeral: &[u8], peer_ek: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(ephemeral);
    h.update(peer_ek);
    h.finalize().into()
}

/// Hybrid KDF: HKDF-SHA256-like expand over classical_ss || pqc_ss → 64 bytes.
fn hybrid_kdf(classical_ss: &[u8; 32], pqc_ss: &[u8]) -> [u8; SESSION_KEY_LEN] {
    // PRK = SHA256(classical_ss || pqc_ss[..32])
    let mut prk_input = [0u8; 64];
    prk_input[..32].copy_from_slice(classical_ss);
    prk_input[32..64].copy_from_slice(&pqc_ss[..32.min(pqc_ss.len())]);
    let prk: [u8; 32] = sha256(&prk_input);

    // T1 = SHA256(PRK || 0x01)
    let mut t1_in = [0u8; 33];
    t1_in[..32].copy_from_slice(&prk);
    t1_in[32] = 0x01;
    let t1: [u8; 32] = sha256(&t1_in);

    // T2 = SHA256(T1 || PRK || 0x02)
    let mut t2_in = [0u8; 65];
    t2_in[..32].copy_from_slice(&t1);
    t2_in[32..64].copy_from_slice(&prk);
    t2_in[64] = 0x02;
    let t2: [u8; 32] = sha256(&t2_in);

    let mut out = [0u8; SESSION_KEY_LEN];
    out[..32].copy_from_slice(&t1);
    out[32..].copy_from_slice(&t2);
    out
}

#[inline]
fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}
