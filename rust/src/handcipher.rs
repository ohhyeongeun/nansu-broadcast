//! Hand cipher layer: digit encoding + mod-10 addition (chain addition or OTP).

use rand::rngs::OsRng;
use rand::Rng;

use crate::chain;
use crate::encoding::Encoder;
use crate::phrases::PhraseBook;

pub const GROUP: usize = 5;

pub fn add_mod10(a: &str, b: &str) -> Result<String, String> {
    if b.len() < a.len() {
        return Err("난수가 평문보다 짧습니다".to_string());
    }
    let mut out = String::with_capacity(a.len());
    for (x, y) in a.bytes().zip(b.bytes()) {
        let d = ((x - b'0') + (y - b'0')) % 10;
        out.push((b'0' + d) as char);
    }
    Ok(out)
}

pub fn sub_mod10(a: &str, b: &str) -> Result<String, String> {
    if b.len() < a.len() {
        return Err("난수가 암호문보다 짧습니다".to_string());
    }
    let mut out = String::with_capacity(a.len());
    for (x, y) in a.bytes().zip(b.bytes()) {
        let d = (10 + (x - b'0') - (y - b'0')) % 10;
        out.push((b'0' + d) as char);
    }
    Ok(out)
}

pub fn random_digits(n: usize) -> String {
    let mut out = String::with_capacity(n);
    for _ in 0..n {
        let d = OsRng.gen_range(0u8..10);
        out.push((b'0' + d) as char);
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OneTimePad {
    pub indicator: String,
    pub digits: String,
}

pub fn new_pad(mut length: usize) -> OneTimePad {
    let rem = length % GROUP;
    if rem != 0 {
        length += GROUP - rem;
    }
    OneTimePad {
        indicator: random_digits(GROUP),
        digits: random_digits(length),
    }
}

fn plain(text: &str, enc: &Encoder, phrases: Option<&PhraseBook>) -> Result<String, String> {
    let encoded = enc.encode(text, phrases)?;
    Ok(enc.pad(&encoded, GROUP))
}

pub fn encrypt_with_seed(
    text: &str,
    seed: &str,
    enc: &Encoder,
    phrases: Option<&PhraseBook>,
) -> Result<String, String> {
    let p = plain(text, enc, phrases)?;
    let ks = chain::keystream(seed, p.len())?;
    add_mod10(&p, &ks)
}

pub fn decrypt_with_seed(
    cipher: &str,
    seed: &str,
    enc: &Encoder,
    phrases: Option<&PhraseBook>,
) -> Result<String, String> {
    let ks = chain::keystream(seed, cipher.len())?;
    let p = sub_mod10(cipher, &ks)?;
    enc.decode(&p, phrases)
}

pub fn encrypt_with_pad(
    text: &str,
    enc: &Encoder,
    phrases: Option<&PhraseBook>,
    pad: Option<OneTimePad>,
) -> Result<(String, OneTimePad), String> {
    let p = plain(text, enc, phrases)?;
    let pad = pad.unwrap_or_else(|| new_pad(p.len()));
    let ct = add_mod10(&p, &pad.digits)?;
    Ok((ct, pad))
}

pub fn decrypt_with_pad(
    cipher: &str,
    pad_digits: &str,
    enc: &Encoder,
    phrases: Option<&PhraseBook>,
) -> Result<String, String> {
    let p = sub_mod10(cipher, pad_digits)?;
    enc.decode(&p, phrases)
}
