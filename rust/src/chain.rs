//! Chain addition (lagged Fibonacci mod 10) keystream generator.

pub const MIN_SEED_DIGITS: usize = 5;

/// Extract ASCII digits in order from reference strings.
pub fn seed_from_refs<I, S>(refs: I) -> String
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut out = String::new();
    for r in refs {
        for ch in r.as_ref().chars() {
            if ch.is_ascii_digit() {
                out.push(ch);
            }
        }
    }
    out
}

pub fn validate_seed(seed: &str) -> Result<String, String> {
    let trimmed = seed.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return Err("씨앗수는 0~9 숫자로만 적어야 합니다".to_string());
    }
    if trimmed.len() < MIN_SEED_DIGITS {
        return Err(format!("씨앗수는 {MIN_SEED_DIGITS}자리 이상이어야 합니다"));
    }
    Ok(trimmed.to_string())
}

pub struct ChainDigits {
    buf: Vec<u8>,
    idx: usize,
}

impl ChainDigits {
    pub fn new(seed: &str) -> Result<Self, String> {
        let valid = validate_seed(seed)?;
        let buf = valid.bytes().map(|b| b - b'0').collect();
        Ok(Self { buf, idx: 0 })
    }
}

impl Iterator for ChainDigits {
    type Item = u8;

    fn next(&mut self) -> Option<u8> {
        let d = (self.buf[self.idx] + self.buf[self.idx + 1]) % 10;
        self.buf.push(d);
        self.idx += 1;
        if self.idx > 4096 {
            self.buf.drain(..self.idx);
            self.idx = 0;
        }
        Some(d)
    }
}

pub fn chain_digits(seed: &str) -> Result<ChainDigits, String> {
    ChainDigits::new(seed)
}

pub fn keystream(seed: &str, length: usize) -> Result<String, String> {
    let gen = chain_digits(seed)?;
    let mut out = String::with_capacity(length);
    for d in gen.take(length) {
        out.push((b'0' + d) as char);
    }
    Ok(out)
}
