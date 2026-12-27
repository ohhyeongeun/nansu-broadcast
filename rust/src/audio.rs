//! 16-tone MFSK WAV audio layer with Reed-Solomon GF(2^8) error correction.
//!
//! Wire format matches Python `nansu/audio.py` (8 kHz 16-bit mono PCM WAV,
//! 256 samples/symbol, 1000 Hz base + 31.25 Hz spacing, Reed-Solomon poly 0x11d FCR=0).

use std::f64::consts::PI;
use std::fs;
use std::path::Path;

pub const RATE: u32 = 8000;
pub const SYMBOL_SAMPLES: usize = 256;
pub const BASE_HZ: f64 = 1000.0;
pub const SPACING_HZ: f64 = (RATE as f64) / (SYMBOL_SAMPLES as f64); // 31.25 Hz
pub const TONES: usize = 16;
pub const AMPLITUDE: f64 = 0.5;
pub const PREAMBLE: &[u8] = &[0, 15, 0, 15, 0, 15, 0, 15];
pub const MAGIC: &[u8; 4] = b"NSA1";
pub const DEFAULT_ECC: usize = 32;

// ============================================================================
// Reed-Solomon GF(2^8) (primitive poly 0x11d, generator = 2, FCR = 0)
// Matches Python `reedsolo.RSCodec(nsym)` byte-for-byte.
// ============================================================================

struct Gf256 {
    exp: [u8; 512],
    log: [u8; 256],
}

impl Gf256 {
    fn new() -> Self {
        let mut exp = [0u8; 512];
        let mut log = [0u8; 256];
        let mut x = 1u16;
        for i in 0..255 {
            exp[i] = x as u8;
            log[x as usize] = i as u8;
            x <<= 1;
            if x & 0x100 != 0 {
                x ^= 0x11d;
            }
        }
        for i in 255..512 {
            exp[i] = exp[i - 255];
        }
        Self { exp, log }
    }

    #[inline]
    fn mul(&self, x: u8, y: u8) -> u8 {
        if x == 0 || y == 0 {
            0
        } else {
            self.exp[self.log[x as usize] as usize + self.log[y as usize] as usize]
        }
    }

    #[inline]
    fn div(&self, x: u8, y: u8) -> u8 {
        assert!(y != 0);
        if x == 0 {
            0
        } else {
            self.exp[(self.log[x as usize] as usize + 255 - self.log[y as usize] as usize) % 255]
        }
    }

    #[inline]
    fn pow(&self, x: u8, p: i32) -> u8 {
        let idx = ((self.log[x as usize] as i32 * p).rem_euclid(255)) as usize;
        self.exp[idx]
    }

    #[inline]
    fn inv(&self, x: u8) -> u8 {
        self.exp[255 - self.log[x as usize] as usize]
    }

    fn poly_mul(&self, p: &[u8], q: &[u8]) -> Vec<u8> {
        let mut r = vec![0u8; p.len() + q.len() - 1];
        for (j, &qv) in q.iter().enumerate() {
            for (i, &pv) in p.iter().enumerate() {
                r[i + j] ^= self.mul(pv, qv);
            }
        }
        r
    }

    fn poly_scale(&self, p: &[u8], x: u8) -> Vec<u8> {
        p.iter().map(|&c| self.mul(c, x)).collect()
    }

    fn poly_add(&self, p: &[u8], q: &[u8]) -> Vec<u8> {
        let len = p.len().max(q.len());
        let mut r = vec![0u8; len];
        let po = len - p.len();
        let qo = len - q.len();
        for (i, &v) in p.iter().enumerate() {
            r[po + i] ^= v;
        }
        for (i, &v) in q.iter().enumerate() {
            r[qo + i] ^= v;
        }
        r
    }

    fn poly_eval(&self, poly: &[u8], x: u8) -> u8 {
        let mut y = poly[0];
        for &c in &poly[1..] {
            y = self.mul(y, x) ^ c;
        }
        y
    }

    fn generator_poly(&self, nsym: usize) -> Vec<u8> {
        let mut g = vec![1u8];
        for i in 0..nsym {
            g = self.poly_mul(&g, &[1u8, self.pow(2, i as i32)]);
        }
        g
    }

    fn rs_encode_block(&self, msg: &[u8], nsym: usize) -> Vec<u8> {
        let gen = self.generator_poly(nsym);
        let mut out = vec![0u8; msg.len() + nsym];
        out[..msg.len()].copy_from_slice(msg);
        for i in 0..msg.len() {
            let coef = out[i];
            if coef != 0 {
                for j in 1..gen.len() {
                    out[i + j] ^= self.mul(gen[j], coef);
                }
            }
        }
        out[..msg.len()].copy_from_slice(msg);
        out
    }

    fn rs_decode_block(&self, block: &[u8], nsym: usize) -> Result<Vec<u8>, String> {
        if block.len() <= nsym || block.len() > 255 {
            return Err("RS block size invalid".to_string());
        }
        let mut msg = block.to_vec();
        // Syndromes: S_i = msg(2^i) for i = 0..nsym
        let mut synd = vec![0u8; nsym];
        let mut has_err = false;
        for i in 0..nsym {
            let s = self.poly_eval(&msg, self.pow(2, i as i32));
            synd[i] = s;
            if s != 0 {
                has_err = true;
            }
        }
        if !has_err {
            msg.truncate(block.len() - nsym);
            return Ok(msg);
        }

        // Berlekamp-Massey for error locator polynomial
        let mut err_loc = vec![1u8];
        let mut old_loc = vec![1u8];
        for i in 0..nsym {
            let mut delta = synd[i];
            for j in 1..err_loc.len() {
                delta ^= self.mul(err_loc[err_loc.len() - 1 - j], synd[i - j]);
            }
            old_loc.push(0);
            if delta != 0 {
                if old_loc.len() > err_loc.len() {
                    let new_loc = self.poly_scale(&old_loc, delta);
                    old_loc = self.poly_scale(&err_loc, self.inv(delta));
                    err_loc = new_loc;
                }
                err_loc = self.poly_add(&err_loc, &self.poly_scale(&old_loc, delta));
            }
        }
        while err_loc.first() == Some(&0) && err_loc.len() > 1 {
            err_loc.remove(0);
        }
        let errs = err_loc.len() - 1;
        if errs * 2 > nsym {
            return Err("Too many errors to correct".to_string());
        }

        // Chien search: position `pos` has locator X = 2^(n - 1 - pos);
        // error iff err_loc(X^-1) == 0.
        let n = msg.len();
        let mut err_pos = Vec::new();
        for pos in 0..n {
            let xi = self.pow(2, (n - 1 - pos) as i32);
            if self.poly_eval(&err_loc, self.inv(xi)) == 0 {
                err_pos.push(pos);
            }
        }
        if err_pos.len() != errs {
            return Err("Could not locate all errors".to_string());
        }

        // Error evaluator polynomial Omega(x) = (S(x) * Lambda(x)) mod x^nsym
        // where S(x) has coefficients in descending order [S_{nsym-1}, ..., S_0].
        let mut synd_rev = synd.clone();
        synd_rev.reverse();
        let prod = self.poly_mul(&synd_rev, &err_loc);
        let omega = &prod[prod.len().saturating_sub(nsym)..];

        // Forney (FCR = 0): Y_k = Omega(X_k^-1) / prod_{j != k} (1 - X_j * X_k^-1)
        for &pos in &err_pos {
            let power = (n - 1 - pos) as i32;
            let xi = self.pow(2, power);
            let xi_inv = self.inv(xi);

            let mut denom = 1u8;
            for &pos2 in &err_pos {
                if pos2 != pos {
                    let xj = self.pow(2, (n - 1 - pos2) as i32);
                    denom = self.mul(denom, 1 ^ self.mul(xj, xi_inv));
                }
            }
            if denom == 0 {
                return Err("Forney denominator is zero".to_string());
            }
            let num = self.poly_eval(omega, xi_inv);
            let mag = self.div(num, denom);
            msg[pos] ^= mag;
        }

        // Verify all syndromes are now 0
        for i in 0..nsym {
            if self.poly_eval(&msg, self.pow(2, i as i32)) != 0 {
                return Err("Verification failed after RS correction".to_string());
            }
        }
        msg.truncate(block.len() - nsym);
        Ok(msg)
    }

    fn encode(&self, data: &[u8], nsym: usize) -> Vec<u8> {
        let chunk_size = 255 - nsym;
        let mut out = Vec::new();
        for chunk in data.chunks(chunk_size) {
            out.extend_from_slice(&self.rs_encode_block(chunk, nsym));
        }
        out
    }

    fn decode(&self, data: &[u8], nsym: usize) -> Result<Vec<u8>, String> {
        let mut out = Vec::new();
        for chunk in data.chunks(255) {
            out.extend_from_slice(&self.rs_decode_block(chunk, nsym)?);
        }
        Ok(out)
    }
}

// ============================================================================
// 16-tone MFSK + WAV
// ============================================================================

#[inline]
fn tone(k: u8) -> f64 {
    BASE_HZ + (k as f64) * SPACING_HZ
}

fn to_symbols(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() * 2);
    for &b in data {
        out.push(b >> 4);
        out.push(b & 0x0F);
    }
    out
}

pub fn encode_wav(payload: &[u8], path: impl AsRef<Path>, ecc: usize) -> Result<f64, String> {
    if ecc == 0 || ecc >= 254 {
        return Err("ecc 값은 1~253 사이여야 합니다".to_string());
    }
    let gf = Gf256::new();
    let mut head = Vec::with_capacity(9);
    head.extend_from_slice(MAGIC);
    head.push(ecc as u8);
    head.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    let head_coded = gf.encode(&head, 32);
    let body_coded = if payload.is_empty() {
        Vec::new()
    } else {
        gf.encode(payload, ecc)
    };

    let mut syms = Vec::with_capacity(PREAMBLE.len() + (head_coded.len() + body_coded.len()) * 2);
    syms.extend_from_slice(PREAMBLE);
    syms.extend_from_slice(&to_symbols(&head_coded));
    syms.extend_from_slice(&to_symbols(&body_coded));

    let num_samples = syms.len() * SYMBOL_SAMPLES;
    let data_bytes_len = num_samples * 2;
    let mut wav = Vec::with_capacity(44 + data_bytes_len);

    // RIFF/WAVE header (16-bit PCM, mono, 8000 Hz)
    wav.extend_from_slice(b"RIFF");
    wav.extend_from_slice(&((36 + data_bytes_len) as u32).to_le_bytes());
    wav.extend_from_slice(b"WAVE");
    wav.extend_from_slice(b"fmt ");
    wav.extend_from_slice(&16u32.to_le_bytes()); // PCM chunk size
    wav.extend_from_slice(&1u16.to_le_bytes()); // PCM format
    wav.extend_from_slice(&1u16.to_le_bytes()); // 1 channel
    wav.extend_from_slice(&RATE.to_le_bytes());
    wav.extend_from_slice(&(RATE * 2).to_le_bytes()); // byte rate
    wav.extend_from_slice(&2u16.to_le_bytes()); // block align
    wav.extend_from_slice(&16u16.to_le_bytes()); // bits per sample
    wav.extend_from_slice(b"data");
    wav.extend_from_slice(&(data_bytes_len as u32).to_le_bytes());

    let mut phase = 0.0f64;
    for &s in &syms {
        let step = 2.0 * PI * tone(s) / (RATE as f64);
        for _ in 0..SYMBOL_SAMPLES {
            let sample = (AMPLITUDE * 32767.0 * phase.sin()) as i16;
            wav.extend_from_slice(&sample.to_le_bytes());
            phase += step;
        }
        phase %= 2.0 * PI;
    }

    fs::write(path.as_ref(), &wav).map_err(|e| format!("WAV 저장 실패: {e}"))?;
    Ok((num_samples as f64) / (RATE as f64))
}

fn goertzel_coeffs() -> [f64; TONES] {
    let mut coeffs = [0.0f64; TONES];
    for k in 0..TONES {
        coeffs[k] = 2.0 * (2.0 * PI * tone(k as u8) / (RATE as f64)).cos();
    }
    coeffs
}

fn detect(samples: &[f64], start: usize, coeffs: &[f64; TONES]) -> u8 {
    let seg = &samples[start..start + SYMBOL_SAMPLES];
    let mut best = 0u8;
    let mut best_p = -1.0f64;
    for (k, &c) in coeffs.iter().enumerate() {
        let mut s1 = 0.0f64;
        let mut s2 = 0.0f64;
        for &x in seg {
            let s0 = x + c * s1 - s2;
            s2 = s1;
            s1 = s0;
        }
        let p = s1 * s1 + s2 * s2 - c * s1 * s2;
        if p > best_p {
            best = k as u8;
            best_p = p;
        }
    }
    best
}

pub fn read_samples(path: impl AsRef<Path>) -> Result<Vec<f64>, String> {
    let bytes = fs::read(path.as_ref()).map_err(|e| format!("WAV 파일을 읽을 수 없습니다: {e}"))?;
    if bytes.len() < 44 || &bytes[0..4] != b"RIFF" || &bytes[8..12] != b"WAVE" {
        return Err("올바른 WAV 파일이 아닙니다".to_string());
    }
    let mut pos = 12usize;
    let mut channels = 0u16;
    let mut sample_rate = 0u32;
    let mut bits_per_sample = 0u16;
    let mut data_slice: Option<&[u8]> = None;

    while pos + 8 <= bytes.len() {
        let cid = &bytes[pos..pos + 4];
        let clen = u32::from_le_bytes(bytes[pos + 4..pos + 8].try_into().unwrap()) as usize;
        let start = pos + 8;
        let end = (start + clen).min(bytes.len());
        match cid {
            b"fmt " if clen >= 16 => {
                channels = u16::from_le_bytes(bytes[start + 2..start + 4].try_into().unwrap());
                sample_rate = u32::from_le_bytes(bytes[start + 4..start + 8].try_into().unwrap());
                bits_per_sample =
                    u16::from_le_bytes(bytes[start + 14..start + 16].try_into().unwrap());
            }
            b"data" => {
                data_slice = Some(&bytes[start..end]);
            }
            _ => {}
        }
        pos = start + clen + (clen % 2);
    }

    if sample_rate != RATE || bits_per_sample != 16 || channels == 0 {
        return Err("이 프로그램이 만든 8 kHz 16비트 WAV만 읽을 수 있습니다".to_string());
    }
    let data = data_slice.ok_or_else(|| "WAV 데이터 청크가 없습니다".to_string())?;
    let ch = channels as usize;
    let mut samples = Vec::with_capacity(data.len() / (2 * ch));
    for frame in data.chunks_exact(2 * ch) {
        let v = i16::from_le_bytes([frame[0], frame[1]]);
        samples.push((v as f64) / 32768.0);
    }
    Ok(samples)
}

pub fn decode_samples(samples: &[f64]) -> Result<Vec<u8>, String> {
    let coeffs = goertzel_coeffs();
    let gf = Gf256::new();
    let mut pos = PREAMBLE.len() * SYMBOL_SAMPLES;

    let read_bytes = |pos: &mut usize, n: usize| -> Result<Vec<u8>, String> {
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            if *pos + 2 * SYMBOL_SAMPLES > samples.len() {
                return Err("소리가 중간에 끊겼습니다".to_string());
            }
            let hi = detect(samples, *pos, &coeffs);
            *pos += SYMBOL_SAMPLES;
            let lo = detect(samples, *pos, &coeffs);
            *pos += SYMBOL_SAMPLES;
            out.push((hi << 4) | lo);
        }
        Ok(out)
    };

    let head_raw = read_bytes(&mut pos, 9 + 32)?;
    let head = gf
        .decode(&head_raw, 32)
        .map_err(|_| "머리말을 복구하지 못했습니다 (잡음이 너무 많거나 다른 파일)".to_string())?;
    if head.len() < 9 || &head[..4] != MAGIC {
        return Err("nansu 소리 파일이 아닙니다".to_string());
    }
    let ecc = head[4] as usize;
    let length = u32::from_be_bytes(head[5..9].try_into().unwrap()) as usize;
    if length == 0 {
        return Ok(Vec::new());
    }
    if ecc == 0 || ecc >= 254 {
        return Err("머리말 ECC 값이 잘못되었습니다".to_string());
    }
    let chunk_size = 255 - ecc;
    let chunks = (length + chunk_size - 1) / chunk_size;
    let coded_len = length + chunks * ecc;
    if pos + coded_len * 2 * SYMBOL_SAMPLES > samples.len() {
        return Err("소리가 머리말에 적힌 길이보다 짧습니다".to_string());
    }
    let body_raw = read_bytes(&mut pos, coded_len)?;
    gf.decode(&body_raw, ecc)
        .map_err(|_| "오류가 너무 많아 복구하지 못했습니다".to_string())
}

pub fn decode_wav(path: impl AsRef<Path>) -> Result<Vec<u8>, String> {
    let samples = read_samples(path)?;
    decode_samples(&samples)
}
