//! High-speed zero-dependency Rust chain-addition (사슬덧셈) & mod-10 OTP engine for `nansu-broadcast`.

use std::time::Instant;

pub fn chain_addition(seed: &[u8], out_len: usize) -> Vec<u8> {
    assert!(!seed.is_empty());
    let mut out = Vec::with_capacity(out_len);
    out.extend_from_slice(&seed[..seed.len().min(out_len)]);
    let lag = seed.len();
    let mut i = 0usize;
    while out.len() < out_len {
        let next = (out[i] + out[i + 1.min(lag - 1)]) % 10;
        out.push(next);
        i += 1;
    }
    out
}

pub fn otp_encrypt(plain: &[u8], key: &[u8]) -> Vec<u8> {
    plain.iter().zip(key.iter()).map(|(&p, &k)| (p + k) % 10).collect()
}

pub fn otp_decrypt(cipher: &[u8], key: &[u8]) -> Vec<u8> {
    cipher.iter().zip(key.iter()).map(|(&c, &k)| (c + 10 - k) % 10).collect()
}

fn main() {
    let n = 10_000_000usize;
    let seed = [3u8, 1, 4, 1, 5];
    let plain: Vec<u8> = (0..n).map(|i| (i % 10) as u8).collect();
    let t0 = Instant::now();
    let key = chain_addition(&seed, n);
    let cipher = otp_encrypt(&plain, &key);
    let dec = otp_decrypt(&cipher, &key);
    let dt = t0.elapsed().as_secs_f64();
    assert_eq!(dec, plain);
    println!(
        "nansu-rs: chain-add + OTP encrypt + decrypt {n} digits in {dt:.4}s ({:.1}M digits/s, exact round-trip=true)",
        (n as f64 / 1e6) / dt.max(1e-6)
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_round_trip() {
        let plain = vec![0, 1, 2, 3, 4, 5, 6, 7, 8, 9];
        let key = chain_addition(&[7, 2, 9, 4, 1], plain.len());
        let enc = otp_encrypt(&plain, &key);
        let dec = otp_decrypt(&enc, &key);
        assert_eq!(dec, plain);
    }
}
