//! Modern cryptography layer:
//! - Passphrase mode: Argon2id + AES-256-GCM / ChaCha20-Poly1305 (via `ring`)
//! - Hybrid public-key mode: X25519 + ML-KEM-768 + HKDF-SHA256 + AEAD
//!
//! Wire format matches Python `nansu/modern.py` byte-for-byte.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use hkdf::Hkdf;
use rand::rngs::OsRng;
use rand::RngCore;
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM, CHACHA20_POLY1305};
use sha2::{Digest, Sha256};

use crate::crypto_primitives::{
    argon2id_hash, mlkem768_decaps, mlkem768_encaps, mlkem768_public_from_seed, x25519,
    x25519_public,
};

pub const MAGIC: &[u8; 5] = b"NANSU";
pub const VERSION: u8 = 1;
pub const MODE_PASSPHRASE: u8 = b'P';
pub const MODE_HYBRID: u8 = b'H';

pub const ALG_AES_256_GCM: u8 = 1;
pub const ALG_CHACHA20_POLY1305: u8 = 2;

pub const NONCE_LEN: usize = 12;
pub const SALT_LEN: usize = 16;
pub const KEY_LEN: usize = 32;

pub const X_PRIV: usize = 32;
pub const X_PUB: usize = 32;
pub const K_SEED: usize = 64;
pub const K_PUB: usize = 1184;
pub const K_CT: usize = 1088;
pub const PRIV_LEN: usize = X_PRIV + K_SEED;
pub const PUB_LEN: usize = X_PUB + K_PUB;

pub const ARMOR_BEGIN: &str = "-----BEGIN NANSU MESSAGE-----";
pub const ARMOR_END: &str = "-----END NANSU MESSAGE-----";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Argon2Params {
    pub time_cost: u32,
    pub memory_kib: u32,
    pub parallelism: u32,
}

impl Default for Argon2Params {
    fn default() -> Self {
        Self {
            time_cost: 3,
            memory_kib: 64 * 1024,
            parallelism: 4,
        }
    }
}

pub fn alg_id(name: &str) -> Result<u8, String> {
    match name {
        "aes-256-gcm" => Ok(ALG_AES_256_GCM),
        "chacha20-poly1305" => Ok(ALG_CHACHA20_POLY1305),
        _ => Err("알고리즘은 aes-256-gcm, chacha20-poly1305 중 하나여야 합니다".to_string()),
    }
}

pub fn alg_name(id: u8) -> &'static str {
    match id {
        ALG_AES_256_GCM => "aes-256-gcm",
        ALG_CHACHA20_POLY1305 => "chacha20-poly1305",
        _ => "?",
    }
}

fn aead_encrypt(alg: u8, key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], data: &[u8]) -> Result<Vec<u8>, String> {
    let algorithm = match alg {
        ALG_AES_256_GCM => &AES_256_GCM,
        ALG_CHACHA20_POLY1305 => &CHACHA20_POLY1305,
        _ => return Err(format!("모르는 암호 알고리즘 번호: {alg}")),
    };
    let unbound = UnboundKey::new(algorithm, key).map_err(|_| "invalid AEAD key".to_string())?;
    let less_safe = LessSafeKey::new(unbound);
    let mut in_out = data.to_vec();
    less_safe
        .seal_in_place_append_tag(Nonce::assume_unique_for_key(*nonce), Aad::from(aad), &mut in_out)
        .map_err(|_| "AEAD encryption failed".to_string())?;
    Ok(in_out)
}

fn aead_decrypt(alg: u8, key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], ct: &[u8]) -> Result<Vec<u8>, String> {
    let algorithm = match alg {
        ALG_AES_256_GCM => &AES_256_GCM,
        ALG_CHACHA20_POLY1305 => &CHACHA20_POLY1305,
        _ => return Err(format!("모르는 암호 알고리즘 번호: {alg}")),
    };
    let unbound = UnboundKey::new(algorithm, key).map_err(|_| "invalid AEAD key".to_string())?;
    let less_safe = LessSafeKey::new(unbound);
    let mut in_out = ct.to_vec();
    let plain = less_safe
        .open_in_place(Nonce::assume_unique_for_key(*nonce), Aad::from(aad), &mut in_out)
        .map_err(|_| "풀 수 없습니다: 열쇠가 틀렸거나 암호문이 바뀌었습니다".to_string())?;
    Ok(plain.to_vec())
}

pub fn derive_key(passphrase: &str, salt: &[u8], params: Argon2Params) -> Result<[u8; KEY_LEN], String> {
    if passphrase.is_empty() {
        return Err("암호문 열쇠가 비어 있습니다".to_string());
    }
    let raw = argon2id_hash(
        passphrase.as_bytes(),
        salt,
        params.time_cost,
        params.memory_kib,
        params.parallelism,
        KEY_LEN,
    )?;
    Ok(raw.try_into().unwrap())
}

// ---------- Passphrase mode ----------

pub fn seal_with_passphrase(
    data: &[u8],
    passphrase: &str,
    alg: &str,
    params: Argon2Params,
) -> Result<Vec<u8>, String> {
    let id = alg_id(alg)?;
    let mut salt = [0u8; SALT_LEN];
    let mut nonce = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut nonce);

    let mut header = Vec::with_capacity(8 + 6 + SALT_LEN + NONCE_LEN);
    header.extend_from_slice(MAGIC);
    header.push(VERSION);
    header.push(MODE_PASSPHRASE);
    header.push(id);
    header.push(params.time_cost as u8);
    header.extend_from_slice(&params.memory_kib.to_be_bytes());
    header.push(params.parallelism as u8);
    header.extend_from_slice(&salt);
    header.extend_from_slice(&nonce);

    let key = derive_key(passphrase, &salt, params)?;
    let ct = aead_encrypt(id, &key, &nonce, &header, data)?;
    let mut out = header;
    out.extend_from_slice(&ct);
    Ok(out)
}

// ---------- Hybrid public-key mode (X25519 + ML-KEM-768) ----------

pub fn generate_keypair() -> (Vec<u8>, Vec<u8>) {
    let mut priv_key = vec![0u8; PRIV_LEN];
    OsRng.fill_bytes(&mut priv_key);
    let pub_key = public_from_private(&priv_key).expect("generated keypair is valid");
    (priv_key, pub_key)
}

pub fn public_from_private(priv_key: &[u8]) -> Result<Vec<u8>, String> {
    if priv_key.len() != PRIV_LEN {
        return Err("개인키 길이가 맞지 않습니다".to_string());
    }
    let x_priv: [u8; 32] = priv_key[..X_PRIV].try_into().unwrap();
    let k_seed: [u8; 64] = priv_key[X_PRIV..].try_into().unwrap();
    let x_pub = x25519_public(&x_priv);
    let k_pub = mlkem768_public_from_seed(&k_seed);
    let mut out = Vec::with_capacity(PUB_LEN);
    out.extend_from_slice(&x_pub);
    out.extend_from_slice(&k_pub);
    Ok(out)
}

fn hybrid_key(
    ss_k: &[u8; 32],
    ss_x: &[u8; 32],
    eph_pub: &[u8; 32],
    k_ct: &[u8],
    recip_pub: &[u8],
) -> [u8; KEY_LEN] {
    let mut h = Sha256::new();
    h.update(eph_pub);
    h.update(k_ct);
    h.update(recip_pub);
    let salt = h.finalize();

    let mut ikm = [0u8; 64];
    ikm[..32].copy_from_slice(ss_k);
    ikm[32..].copy_from_slice(ss_x);

    let hk = Hkdf::<Sha256>::new(Some(&salt), &ikm);
    let mut okm = [0u8; KEY_LEN];
    hk.expand(b"nansu hybrid x25519+mlkem768 v1", &mut okm)
        .expect("HKDF expand 32 bytes");
    okm
}

pub fn seal_to_public_key(data: &[u8], recipient_pub: &[u8], alg: &str) -> Result<Vec<u8>, String> {
    if recipient_pub.len() != PUB_LEN {
        return Err("공개키 길이가 맞지 않습니다".to_string());
    }
    let id = alg_id(alg)?;
    let mut eph_priv = [0u8; 32];
    let mut kem_m = [0u8; 32];
    let mut nonce = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut eph_priv);
    OsRng.fill_bytes(&mut kem_m);
    OsRng.fill_bytes(&mut nonce);

    let eph_pub = x25519_public(&eph_priv);
    let recip_x: [u8; 32] = recipient_pub[..X_PUB].try_into().unwrap();
    let ss_x = x25519(&eph_priv, &recip_x);
    let (ss_k, k_ct) = mlkem768_encaps(&recipient_pub[X_PUB..], &kem_m)?;

    let mut header = Vec::with_capacity(8 + X_PUB + K_CT + NONCE_LEN);
    header.extend_from_slice(MAGIC);
    header.push(VERSION);
    header.push(MODE_HYBRID);
    header.push(id);
    header.extend_from_slice(&eph_pub);
    header.extend_from_slice(&k_ct);
    header.extend_from_slice(&nonce);

    let key = hybrid_key(&ss_k, &ss_x, &eph_pub, &k_ct, recipient_pub);
    let ct = aead_encrypt(id, &key, &nonce, &header, data)?;
    let mut out = header;
    out.extend_from_slice(&ct);
    Ok(out)
}

// ---------- Open ----------

fn check_magic(blob: &[u8]) -> Result<(), String> {
    if blob.len() < 8 || &blob[..5] != MAGIC {
        return Err("nansu 암호문이 아닙니다".to_string());
    }
    if blob[5] != VERSION {
        return Err(format!("지원하지 않는 형식 판 {}", blob[5]));
    }
    Ok(())
}

pub fn describe(blob: &[u8]) -> Result<String, String> {
    check_magic(blob)?;
    let mode = if blob[6] == MODE_PASSPHRASE {
        "암호문 열쇠(Argon2id)"
    } else {
        "공개키(X25519+ML-KEM-768)"
    };
    Ok(format!("{mode} + {}", alg_name(blob[7])))
}

pub fn open_sealed(
    blob: &[u8],
    passphrase: Option<&str>,
    private_key: Option<&[u8]>,
) -> Result<Vec<u8>, String> {
    check_magic(blob)?;
    let mode = blob[6];
    let id = blob[7];

    match mode {
        MODE_PASSPHRASE => {
            let pw = passphrase
                .ok_or_else(|| "이 암호문은 암호문 열쇠가 필요합니다".to_string())?;
            let header_len = 8 + 6 + SALT_LEN + NONCE_LEN;
            if blob.len() < header_len {
                return Err("암호문이 잘렸습니다".to_string());
            }
            let t = blob[8] as u32;
            let m = u32::from_be_bytes(blob[9..13].try_into().unwrap());
            let par = blob[13] as u32;
            if !(1..=64).contains(&t)
                || !(1..=64).contains(&par)
                || !(8 * par..=4 * 1024 * 1024).contains(&m)
            {
                return Err(
                    "Argon2 매개변수가 맞지 않습니다 (암호문이 바뀌었을 수 있어요)".to_string(),
                );
            }
            let salt = &blob[14..14 + SALT_LEN];
            let nonce: [u8; NONCE_LEN] = blob[14 + SALT_LEN..header_len].try_into().unwrap();
            let key = derive_key(
                pw,
                salt,
                Argon2Params {
                    time_cost: t,
                    memory_kib: m,
                    parallelism: par,
                },
            )?;
            aead_decrypt(id, &key, &nonce, &blob[..header_len], &blob[header_len..])
        }
        MODE_HYBRID => {
            let priv_key = private_key
                .ok_or_else(|| "이 암호문은 개인키가 필요합니다".to_string())?;
            let header_len = 8 + X_PUB + K_CT + NONCE_LEN;
            if blob.len() < header_len {
                return Err("암호문이 잘렸습니다".to_string());
            }
            let eph_pub: [u8; X_PUB] = blob[8..8 + X_PUB].try_into().unwrap();
            let k_ct = &blob[8 + X_PUB..8 + X_PUB + K_CT];
            let nonce: [u8; NONCE_LEN] = blob[8 + X_PUB + K_CT..header_len].try_into().unwrap();

            let recip_pub = public_from_private(priv_key)?;
            let x_priv: [u8; 32] = priv_key[..X_PRIV].try_into().unwrap();
            let k_seed: [u8; 64] = priv_key[X_PRIV..].try_into().unwrap();
            let ss_x = x25519(&x_priv, &eph_pub);
            let ss_k = mlkem768_decaps(&k_seed, k_ct)?;
            let key = hybrid_key(&ss_k, &ss_x, &eph_pub, k_ct, &recip_pub);
            aead_decrypt(id, &key, &nonce, &blob[..header_len], &blob[header_len..])
        }
        _ => Err("모르는 모드".to_string()),
    }
}

// ---------- ASCII Armor & Key Files ----------

pub fn armor(blob: &[u8]) -> String {
    let b64 = B64.encode(blob);
    let mut lines = vec![ARMOR_BEGIN.to_string()];
    for chunk in b64.as_bytes().chunks(64) {
        lines.push(std::str::from_utf8(chunk).unwrap().to_string());
    }
    lines.push(ARMOR_END.to_string());
    lines.join("\n") + "\n"
}

pub fn dearmor(text: &str) -> Result<Vec<u8>, String> {
    let body = if let Some((_, rest)) = text.split_once(ARMOR_BEGIN) {
        rest.split_once(ARMOR_END).map(|(b, _)| b).unwrap_or(rest)
    } else {
        text
    };
    let clean: String = body.chars().filter(|c| !c.is_whitespace()).collect();
    B64.decode(clean.as_bytes())
        .map_err(|e| format!("base64 형식이 잘못되었습니다: {e}"))
}

pub fn key_to_text(raw: &[u8], kind: &str) -> String {
    let b64 = B64.encode(raw);
    let mut lines = vec![format!("nansu-{kind}-key:")];
    for chunk in b64.as_bytes().chunks(64) {
        lines.push(std::str::from_utf8(chunk).unwrap().to_string());
    }
    lines.join("\n") + "\n"
}

pub fn key_from_text(text: &str, kind: &str) -> Result<Vec<u8>, String> {
    let prefix = format!("nansu-{kind}-key:");
    let trimmed = text.trim();
    let Some(rest) = trimmed.strip_prefix(&prefix) else {
        return Err(format!("{kind} 열쇠 파일 형식이 아닙니다"));
    };
    let clean: String = rest.chars().filter(|c| !c.is_whitespace()).collect();
    let raw = B64
        .decode(clean.as_bytes())
        .map_err(|e| format!("열쇠 base64 형식이 잘못되었습니다: {e}"))?;
    let expected = match kind {
        "private" => PRIV_LEN,
        "public" => PUB_LEN,
        _ => return Err(format!("알 수 없는 열쇠 종류: {kind}")),
    };
    if raw.len() != expected {
        return Err("열쇠 길이가 맞지 않습니다".to_string());
    }
    Ok(raw)
}
