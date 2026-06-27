// ============================================================
// ZTL Security Integration Tests
// Run: cargo test --test security_integration
// ============================================================

// ─────────────────────────────────────────────────────────────────────────────
// Module 1 — DLP scanner (inline pattern subset)
// ─────────────────────────────────────────────────────────────────────────────
mod dlp {
    use regex::Regex;

    const PATTERNS: &[(&str, &str)] = &[
        ("TOP_SECRET",     r"(?i)\bTOP[\s_-]?SECRET\b"),
        ("DRDO",           r"(?i)\bDRDO\b"),
        ("T90_TANK",       r"(?i)\bT-?90\b"),
        ("AADHAAR",        r"\b[0-9]{4}[\s-]?[0-9]{4}[\s-]?[0-9]{4}\b"),
        ("NATO_SECRET",    r"(?i)\bNATO[\s_-]SECRET\b"),
        ("PASSWORD_FIELD", r"(?i)password\s*[:=]\s*\S+"),
    ];

    fn scan(text: &str) -> Vec<&'static str> {
        PATTERNS.iter()
            .filter(|(_, p)| Regex::new(p).unwrap().is_match(text))
            .map(|(n, _)| *n)
            .collect()
    }

    #[test] fn detects_top_secret()    { assert!(scan("Classification: TOP SECRET").contains(&"TOP_SECRET")); }
    #[test] fn detects_drdo()           { assert!(scan("DRDO quarterly report").contains(&"DRDO")); }
    #[test] fn detects_t90()            { assert!(scan("T-90 tank telemetry").contains(&"T90_TANK")); }
    #[test] fn detects_aadhaar()        { assert!(scan("Aadhaar: 1234 5678 9012").contains(&"AADHAAR")); }
    #[test] fn clean_text_no_hits()     { assert!(scan("The weather is fine. Meeting at 3pm.").is_empty()); }
    #[test] fn detects_password()       { assert!(scan("password: hunter2").contains(&"PASSWORD_FIELD")); }
    #[test] fn detects_nato()           { assert!(scan("NATO SECRET briefing").contains(&"NATO_SECRET")); }
}

// ─────────────────────────────────────────────────────────────────────────────
// Module 2 — Shamir GF-256 arithmetic
// ─────────────────────────────────────────────────────────────────────────────
mod shamir {
    fn gf_mul(mut a: u8, mut b: u8) -> u8 {
        let mut r = 0u8;
        while b > 0 {
            if b & 1 != 0 { r ^= a; }
            let c = a & 0x80; a <<= 1;
            if c != 0 { a ^= 0x1b; }
            b >>= 1;
        }
        r
    }

    fn gf_inv(a: u8) -> u8 {
        assert_ne!(a, 0);
        let (mut r, mut base, mut e) = (1u8, a, 254u8);
        while e > 0 {
            if e & 1 != 0 { r = gf_mul(r, base); }
            base = gf_mul(base, base);
            e >>= 1;
        }
        r
    }

    fn eval_poly(coeffs: &[u8], x: u8) -> u8 {
        coeffs.iter().rev().fold(0u8, |acc, &c| gf_mul(acc, x) ^ c)
    }

    fn lagrange_at_zero(pts: &[(u8, u8)]) -> u8 {
        pts.iter().enumerate().fold(0u8, |s, (i, &(xi, yi))| {
            let (mut num, mut den) = (1u8, 1u8);
            for (j, &(xj, _)) in pts.iter().enumerate() {
                if i != j { num = gf_mul(num, xj); den = gf_mul(den, xi ^ xj); }
            }
            s ^ gf_mul(yi, gf_mul(num, gf_inv(den)))
        })
    }

    fn split(secret: u8, k: u8, n: u8) -> Vec<(u8, u8)> {
        use rand::RngCore;
        let mut coeffs = vec![0u8; k as usize];
        coeffs[0] = secret;
        rand::thread_rng().fill_bytes(&mut coeffs[1..]);
        (1..=n).map(|i| (i, eval_poly(&coeffs, i))).collect()
    }

    #[test] fn two_of_three()          { let s = 0xABu8; assert_eq!(lagrange_at_zero(&split(s,2,3)[..2]), s); }
    #[test] fn three_of_five()         { let s = 0x42u8; assert_eq!(lagrange_at_zero(&split(s,3,5)[..3]), s); }
    #[test] fn any_k_shares_work()     { let s=0xFFu8; let sh=split(s,3,5); assert_eq!(lagrange_at_zero(&[sh[0],sh[2],sh[4]]), s); }
    #[test] fn gf_inv_all_nonzero()    { for a in 1u8..=255 { assert_eq!(gf_mul(a, gf_inv(a)), 1); } }
    #[test] fn gf_mul_identity()       { for a in 0u8..=255 { assert_eq!(gf_mul(a, 1), a); } }
}

// ─────────────────────────────────────────────────────────────────────────────
// Module 3 — ML-KEM-768 (FIPS 203)
// ─────────────────────────────────────────────────────────────────────────────
mod ml_kem_tests {
    use ml_kem::{MlKem768, Kem, Decapsulate, Encapsulate, TryKeyInit, KeyExport};

    #[test]
    fn kem768_shared_secret_matches() {
        // generate_keypair() uses OS entropy (getrandom feature enabled)
        let (dk, ek) = MlKem768::generate_keypair();
        // encapsulate() also uses getrandom
        let (ct, ss_send) = ek.encapsulate();
        // decapsulate() is infallible per FIPS 203 spec
        let ss_recv = dk.decapsulate(&ct);
        assert_eq!(ss_send, ss_recv);
    }

    #[test]
    fn kem768_each_session_unique() {
        let (_dk, ek) = MlKem768::generate_keypair();
        let (_, ss1) = ek.encapsulate();
        let (_, ss2) = ek.encapsulate();
        assert_ne!(ss1, ss2);
    }

    #[test]
    fn kem768_wrong_key_different_ss() {
        let (_dk1, ek1) = MlKem768::generate_keypair();
        let (dk2, _ek2) = MlKem768::generate_keypair();
        let (ct, ss_send) = ek1.encapsulate();
        // ML-KEM spec: wrong dk returns pseudorandom result, not an error
        let ss_recv = dk2.decapsulate(&ct);
        assert_ne!(ss_send, ss_recv);
    }

    #[test]
    fn kem768_key_roundtrip_serialization() {
        let (dk, ek) = MlKem768::generate_keypair();
        // Serialize → deserialize encapsulation key
        let ek_bytes = ek.to_bytes();
        let ek2 = ml_kem::EncapsulationKey768::new_from_slice(ek_bytes.as_slice()).unwrap();
        // Both should produce the same shared secret
        let (ct, ss1) = ek.encapsulate();
        let ss2 = dk.decapsulate(&ct);
        assert_eq!(ss1, ss2);
        // And ek2 should encapsulate to something dk can decapsulate
        let (ct2, ss3) = ek2.encapsulate();
        let ss4 = dk.decapsulate(&ct2);
        assert_eq!(ss3, ss4);
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Module 4 — ML-DSA-65 (FIPS 204)
// ─────────────────────────────────────────────────────────────────────────────
mod ml_dsa_tests {
    use ml_dsa::{MlDsa65, SigningKey, Signer, Verifier, Keypair, KeyInit};

    fn fresh_key() -> SigningKey<MlDsa65> {
        use rand::RngCore;
        let mut seed = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut seed);
        SigningKey::<MlDsa65>::from_seed(&ml_dsa::Seed::from(seed))
    }

    #[test]
    fn sign_verify_roundtrip() {
        let sk = fresh_key();
        let vk = sk.verifying_key();
        let sig = sk.sign(b"TOP SECRET: DRDO briefing");
        assert!(vk.verify(b"TOP SECRET: DRDO briefing", &sig).is_ok());
    }

    #[test]
    fn verify_rejects_tampered_msg() {
        let sk = fresh_key();
        let vk = sk.verifying_key();
        let sig = sk.sign(b"original");
        assert!(vk.verify(b"tampered", &sig).is_err());
    }

    #[test]
    fn verify_rejects_wrong_key() {
        let sk1 = fresh_key();
        let sk2 = fresh_key();
        let vk2 = sk2.verifying_key();
        let sig = sk1.sign(b"test");
        assert!(vk2.verify(b"test", &sig).is_err());
    }

    #[test]
    fn deterministic_from_same_seed() {
        let seed = ml_dsa::Seed::from([0x42u8; 32]);
        let sk1 = SigningKey::<MlDsa65>::from_seed(&seed);
        let sk2 = SigningKey::<MlDsa65>::from_seed(&seed);
        let sig1 = sk1.sign(b"determinism check");
        let sig2 = sk2.sign(b"determinism check");
        assert_eq!(sig1, sig2);
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Module 5 — Hybrid KDF
// ─────────────────────────────────────────────────────────────────────────────
mod hybrid_kdf_tests {
    use sha2::{Sha256, Digest};

    fn kdf(c: &[u8; 32], p: &[u8; 32]) -> [u8; 64] {
        let mut prk_in = [0u8; 64];
        prk_in[..32].copy_from_slice(c); prk_in[32..].copy_from_slice(p);
        let prk: [u8; 32] = Sha256::digest(prk_in).into();
        let mut t1_in = [0u8; 33]; t1_in[..32].copy_from_slice(&prk); t1_in[32] = 0x01;
        let t1: [u8; 32] = Sha256::digest(t1_in).into();
        let mut t2_in = [0u8; 65]; t2_in[..32].copy_from_slice(&t1); t2_in[32..64].copy_from_slice(&prk); t2_in[64] = 0x02;
        let t2: [u8; 32] = Sha256::digest(t2_in).into();
        let mut out = [0u8; 64]; out[..32].copy_from_slice(&t1); out[32..].copy_from_slice(&t2);
        out
    }

    #[test] fn non_zero()          { assert!(kdf(&[1u8;32],&[2u8;32]).iter().any(|&b|b!=0)); }
    #[test] fn different_inputs()  { assert_ne!(kdf(&[1u8;32],&[2u8;32]), kdf(&[3u8;32],&[4u8;32])); }
    #[test] fn halves_differ()     { let k=kdf(&[0xAAu8;32],&[0xBBu8;32]); assert_ne!(&k[..32],&k[32..]); }
    #[test] fn deterministic()     { assert_eq!(kdf(&[42u8;32],&[99u8;32]), kdf(&[42u8;32],&[99u8;32])); }
}

// ─────────────────────────────────────────────────────────────────────────────
// Module 6 — Resource guardian mode logic
// ─────────────────────────────────────────────────────────────────────────────
mod resource_guard_tests {
    #[derive(Clone, Copy)] enum Mode { Normal, Constrained, Minimal }
    fn backup_interval(m: Mode) -> u64 { match m { Mode::Normal=>300, Mode::Constrained=>900, Mode::Minimal=>0 } }
    fn dlp_limit(m: Mode) -> usize     { match m { Mode::Normal=>usize::MAX, Mode::Constrained=>8, Mode::Minimal=>3 } }
    fn chat_buf(m: Mode) -> usize      { match m { Mode::Normal=>131072, Mode::Constrained=>16384, Mode::Minimal=>4096 } }

    #[test] fn backup_suspended_in_minimal()    { assert_eq!(backup_interval(Mode::Minimal), 0); }
    #[test] fn constrained_longer_backup()       { assert!(backup_interval(Mode::Constrained) > backup_interval(Mode::Normal)); }
    #[test] fn dlp_decreases_under_pressure()    { assert!(dlp_limit(Mode::Normal) > dlp_limit(Mode::Constrained) && dlp_limit(Mode::Constrained) > dlp_limit(Mode::Minimal)); }
    #[test] fn chat_buf_minimal_smallest()       { assert!(chat_buf(Mode::Minimal) < chat_buf(Mode::Constrained) && chat_buf(Mode::Constrained) < chat_buf(Mode::Normal)); }
}

// ─────────────────────────────────────────────────────────────────────────────
// Module 7 — AES-256-GCM encryption round-trip
// ─────────────────────────────────────────────────────────────────────────────
mod aes_gcm_tests {
    use aes_gcm::{Aes256Gcm, KeyInit, aead::Aead};
    use rand::RngCore;

    #[test]
    fn encrypt_decrypt_roundtrip() {
        let mut key=[0u8;32]; let mut nonce=[0u8;12];
        rand::thread_rng().fill_bytes(&mut key);
        rand::thread_rng().fill_bytes(&mut nonce);
        let pt = b"TOP SECRET backup snapshot";
        let c  = Aes256Gcm::new_from_slice(&key).unwrap();
        let ct = c.encrypt(nonce.as_slice().into(), pt.as_ref()).unwrap();
        assert_eq!(c.decrypt(nonce.as_slice().into(), ct.as_ref()).unwrap(), pt);
    }

    #[test]
    fn tampered_fails_auth() {
        let c = Aes256Gcm::new_from_slice(&[0u8;32]).unwrap();
        let mut ct = c.encrypt([0u8;12].as_slice().into(), b"secret".as_ref()).unwrap();
        ct[0] ^= 0xFF;
        assert!(c.decrypt([0u8;12].as_slice().into(), ct.as_ref()).is_err());
    }

    #[test]
    fn different_keys_different_output() {
        let n=[0u8;12]; let pt=b"same plaintext";
        let c1=Aes256Gcm::new_from_slice(&[0xAAu8;32]).unwrap();
        let c2=Aes256Gcm::new_from_slice(&[0xBBu8;32]).unwrap();
        assert_ne!(
            c1.encrypt(n.as_slice().into(), pt.as_ref()).unwrap(),
            c2.encrypt(n.as_slice().into(), pt.as_ref()).unwrap()
        );
    }
}
