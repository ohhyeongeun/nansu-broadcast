//! Layer chaining pipeline: encoding + hand cipher -> modern crypto -> broadcast / armor / PNG / WAV.

use crate::codebook::DEFAULT_CODEBOOK_KEY;
use crate::encoding::{make_encoder, Encoder};
use crate::phrases::PhraseBook;
use crate::{audio, broadcast, chain, handcipher, modern, stego};

pub const OUTPUTS: &[&str] = &["script", "groups", "armor", "plain", "image", "wav"];

#[derive(Debug, Clone)]
pub struct HandLayer {
    pub method: String, // "seed" | "refs" | "otp"
    pub seed: Option<String>,
    pub refs: Vec<String>,
    pub encoding: String, // "jamo" | "checkerboard"
    pub codebook_key: String,
    pub phrases: Option<PhraseBook>,
    pub pad_digits: Option<String>,
    pub call_sign: Option<String>,
}

impl HandLayer {
    pub fn new(method: impl Into<String>) -> Self {
        Self {
            method: method.into(),
            seed: None,
            refs: Vec::new(),
            encoding: "jamo".to_string(),
            codebook_key: DEFAULT_CODEBOOK_KEY.to_string(),
            phrases: None,
            pad_digits: None,
            call_sign: None,
        }
    }

    pub fn resolved_seed(&self) -> Result<String, String> {
        if self.method == "refs" {
            chain::validate_seed(&chain::seed_from_refs(&self.refs))
        } else {
            chain::validate_seed(self.seed.as_deref().unwrap_or(""))
        }
    }

    pub fn encoder(&self) -> Result<Encoder, String> {
        make_encoder(&self.encoding, &self.codebook_key)
    }
}

#[derive(Debug, Clone)]
pub struct LockLayer {
    pub passphrase: Option<String>,
    pub public_key: Option<Vec<u8>>,
    pub private_key: Option<Vec<u8>>,
    pub alg: String,
    pub argon2: modern::Argon2Params,
}

impl Default for LockLayer {
    fn default() -> Self {
        Self {
            passphrase: None,
            public_key: None,
            private_key: None,
            alg: "chacha20-poly1305".to_string(),
            argon2: modern::Argon2Params::default(),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct SendResult {
    pub text_out: Option<String>,
    pub sheet: Option<String>,
    pub file_path: Option<String>,
    pub seconds: Option<f64>,
}

#[derive(Debug, Clone)]
pub struct SendOptions {
    pub hand: Option<HandLayer>,
    pub lock: Option<LockLayer>,
    pub output: String,
    pub cover: Option<String>,
    pub out_path: Option<String>,
    pub scatter_key: Option<String>,
    pub call_sign: Option<String>,
    pub recipient: String,
    pub subject: String,
    pub repeat: usize,
    pub ecc: usize,
}

impl Default for SendOptions {
    fn default() -> Self {
        Self {
            hand: None,
            lock: None,
            output: "script".to_string(),
            cover: None,
            out_path: None,
            scatter_key: None,
            call_sign: None,
            recipient: "15호 탐사대원".to_string(),
            subject: "물리".to_string(),
            repeat: 2,
            ecc: audio::DEFAULT_ECC,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ReceiveOptions {
    pub text_in: Option<String>,
    pub image: Option<String>,
    pub wav: Option<String>,
    pub hand: Option<HandLayer>,
    pub lock: Option<LockLayer>,
    pub scatter_key: Option<String>,
    pub verify: bool,
}

impl Default for ReceiveOptions {
    fn default() -> Self {
        Self {
            text_in: None,
            image: None,
            wav: None,
            hand: None,
            lock: None,
            scatter_key: None,
            verify: true,
        }
    }
}

pub fn hand_encrypt(text: &str, hand: &HandLayer) -> Result<(broadcast::Message, String), String> {
    let enc = hand.encoder()?;
    let desc = enc.describe();
    let phrase_map = hand.phrases.as_ref().map(|p| &p.by_code);
    match hand.method.as_str() {
        "seed" | "refs" => {
            let seed = hand.resolved_seed()?;
            let body = handcipher::encrypt_with_seed(text, &seed, &enc, hand.phrases.as_ref())?;
            let msg = broadcast::Message::new(body).with_call_sign(hand.call_sign.clone());
            let refs_slice = if hand.method == "refs" {
                Some(hand.refs.as_slice())
            } else {
                None
            };
            let sheet =
                broadcast::decode_sheet(&desc, Some(&seed), refs_slice, None, None, phrase_map)?;
            Ok((msg, sheet))
        }
        "otp" => {
            let (body, pad) =
                handcipher::encrypt_with_pad(text, &enc, hand.phrases.as_ref(), None)?;
            let msg = broadcast::Message::new(body)
                .with_call_sign(hand.call_sign.clone())
                .with_indicator(Some(pad.indicator.clone()));
            let sheet = broadcast::decode_sheet(
                &desc,
                None,
                None,
                Some(&pad.digits),
                Some(&pad.indicator),
                phrase_map,
            )?;
            Ok((msg, sheet))
        }
        _ => Err("손 암호 방식은 seed, refs, otp 중 하나입니다".to_string()),
    }
}

pub fn hand_decrypt(msg: &broadcast::Message, hand: &HandLayer) -> Result<String, String> {
    let enc = hand.encoder()?;
    match hand.method.as_str() {
        "seed" | "refs" => {
            let seed = hand.resolved_seed()?;
            handcipher::decrypt_with_seed(&msg.body, &seed, &enc, hand.phrases.as_ref())
        }
        "otp" => {
            let pad = hand
                .pad_digits
                .as_deref()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "일회용 난수표가 필요합니다".to_string())?;
            handcipher::decrypt_with_pad(&msg.body, pad, &enc, hand.phrases.as_ref())
        }
        _ => Err("손 암호 방식은 seed, refs, otp 중 하나입니다".to_string()),
    }
}

pub fn send(text: &str, mut opts: SendOptions) -> Result<SendResult, String> {
    if !OUTPUTS.contains(&opts.output.as_str()) {
        return Err(format!(
            "출력 형식은 {} 중 하나입니다",
            OUTPUTS.join(", ")
        ));
    }
    let mut res = SendResult::default();
    let mut payload_text = text.to_string();
    let mut msg = None;

    if let Some(hand) = opts.hand.as_mut() {
        if opts.call_sign.is_some() && hand.call_sign.is_none() {
            hand.call_sign = opts.call_sign.clone();
        }
        let (m, sheet) = hand_encrypt(text, hand)?;
        payload_text = broadcast::render(&m, "groups", &opts.recipient, &opts.subject, opts.repeat)?;
        res.sheet = Some(sheet);
        msg = Some(m);
    }

    let mut blob = None;
    if let Some(lock) = &opts.lock {
        let data = payload_text.as_bytes();
        if let Some(pk) = &lock.public_key {
            blob = Some(modern::seal_to_public_key(data, pk, &lock.alg)?);
        } else if let Some(pw) = &lock.passphrase {
            blob = Some(modern::seal_with_passphrase(data, pw, &lock.alg, lock.argon2)?);
        } else {
            return Err("현대 암호 층에는 암호문 열쇠나 공개키가 필요합니다".to_string());
        }
    }

    if (opts.output == "image" || opts.output == "wav") && blob.is_none() && opts.hand.is_none() {
        return Err(
            "숨기거나 소리로 내보내기 전에 암호 층(손 암호나 현대 암호)을 하나 이상 쓰세요"
                .to_string(),
        );
    }

    let payload = blob
        .as_deref()
        .unwrap_or_else(|| payload_text.as_bytes());

    match opts.output.as_str() {
        "image" => {
            let (Some(cover), Some(out_path)) = (&opts.cover, &opts.out_path) else {
                return Err("그림 숨기기에는 바탕 그림과 결과 PNG 경로가 필요합니다".to_string());
            };
            stego::embed(cover, payload, out_path, opts.scatter_key.as_deref(), true)?;
            res.file_path = Some(out_path.clone());
        }
        "wav" => {
            let Some(out_path) = &opts.out_path else {
                return Err("WAV 결과 경로가 필요합니다".to_string());
            };
            let secs = audio::encode_wav(payload, out_path, opts.ecc)?;
            res.seconds = Some(secs);
            res.file_path = Some(out_path.clone());
        }
        "script" | "groups" => {
            let m = if let Some(b) = &blob {
                broadcast::Message::new(broadcast::bytes_to_digits(b))
                    .with_call_sign(opts.call_sign.clone())
            } else if let Some(m) = msg {
                m
            } else {
                return Err(
                    "방송으로 내보내려면 손 암호나 현대 암호 층이 하나는 있어야 합니다".to_string(),
                );
            };
            res.text_out = Some(broadcast::render(
                &m,
                &opts.output,
                &opts.recipient,
                &opts.subject,
                opts.repeat,
            )?);
        }
        "armor" => {
            let Some(b) = &blob else {
                return Err("armor 포장은 현대 암호 층이 있어야 합니다".to_string());
            };
            res.text_out = Some(modern::armor(b));
        }
        "plain" => {
            res.text_out = Some(if payload_text.ends_with('\n') {
                payload_text
            } else {
                format!("{payload_text}\n")
            });
        }
        _ => unreachable!(),
    }
    Ok(res)
}

pub fn receive(opts: ReceiveOptions) -> Result<String, String> {
    let raw = if let Some(img) = &opts.image {
        Some(stego::extract(img, opts.scatter_key.as_deref())?)
    } else if let Some(wav) = &opts.wav {
        Some(audio::decode_wav(wav)?)
    } else if opts.text_in.is_some() {
        None
    } else {
        return Err("받은 글, 그림, 소리 가운데 하나가 필요합니다".to_string());
    };

    let payload_text = if let Some(lock) = &opts.lock {
        let bytes = match raw {
            Some(b) => b,
            None => {
                let text = opts.text_in.as_deref().unwrap();
                if text.contains(modern::ARMOR_BEGIN) {
                    modern::dearmor(text)?
                } else {
                    let parsed = broadcast::parse(text, opts.verify)?;
                    broadcast::digits_to_bytes(&parsed.body)?
                }
            }
        };
        let plain = modern::open_sealed(
            &bytes,
            lock.passphrase.as_deref(),
            lock.private_key.as_deref(),
        )?;
        String::from_utf8(plain).map_err(|e| format!("UTF-8 복호화 오류: {e}"))?
    } else if let Some(bytes) = raw {
        if bytes.starts_with(modern::MAGIC) {
            return Err(
                "현대 암호로 잠긴 내용입니다. 암호문 열쇠나 개인키를 주세요".to_string(),
            );
        }
        String::from_utf8(bytes).map_err(|e| format!("UTF-8 디코딩 오류: {e}"))?
    } else {
        opts.text_in.unwrap()
    };

    let Some(hand) = &opts.hand else {
        return Ok(payload_text.trim_end_matches('\n').to_string());
    };
    let parsed = broadcast::parse(&payload_text, opts.verify)?;
    hand_decrypt(&parsed, hand)
}

pub fn pad_from_sheet(sheet: &str) -> Result<String, String> {
    let marker = "■ 일회용 난수표";
    let Some((_, rest)) = sheet.split_once(marker) else {
        return Err("해독표에 일회용 난수표가 없습니다".to_string());
    };
    let mut digits = String::new();
    for line in rest.lines().skip(1) {
        let trimmed = line.trim();
        if trimmed.is_empty()
            || !trimmed
                .bytes()
                .all(|b| b.is_ascii_digit() || b == b' ')
        {
            break;
        }
        for b in trimmed.bytes() {
            if b.is_ascii_digit() {
                digits.push(b as char);
            }
        }
    }
    Ok(digits)
}
