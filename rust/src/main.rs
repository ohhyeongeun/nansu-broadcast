//! High-speed zero-dependency Rust chain-addition (사슬덧셈) & mod-10 OTP engine for `nansu-broadcast`.

use std::time::Instant;

pub fn chain_addition(seed: &[u8], out_len: usize) -> Vec<u8> {
    assert!(!seed.is_empty());
    let off = 1.min(seed.len() - 1);
    let mut buf = Vec::with_capacity(seed.len() + out_len);
    buf.extend_from_slice(seed);
    for i in 0..out_len {
        let next = (buf[i] + buf[i + off]) % 10;
        buf.push(next);
    }
    buf.split_off(seed.len())
}

pub fn otp_encrypt(plain: &[u8], key: &[u8]) -> Vec<u8> {
    assert!(
        key.len() >= plain.len(),
        "key length ({}) must be at least plaintext length ({})",
        key.len(),
        plain.len()
    );
    plain.iter().zip(key.iter()).map(|(&p, &k)| (p + k) % 10).collect()
}

pub fn otp_decrypt(cipher: &[u8], key: &[u8]) -> Vec<u8> {
    assert!(
        key.len() >= cipher.len(),
        "key length ({}) must be at least ciphertext length ({})",
        key.len(),
        cipher.len()
    );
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

    #[test]
    fn test_chain_addition_excludes_seed_matches_python() {
        assert_eq!(
            chain_addition(&[1, 2, 3, 4, 5], 10),
            vec![3, 5, 7, 9, 8, 8, 2, 6, 7, 6]
        );
    }

    #[test]
    fn test_chain_addition_zero_length() {
        assert_eq!(chain_addition(&[1, 2, 3, 4, 5], 0), Vec::<u8>::new());
    }

    #[test]
    #[should_panic(expected = "key length (2) must be at least plaintext length (3)")]
    fn test_otp_encrypt_rejects_short_key() {
        otp_encrypt(&[1, 2, 3], &[4, 5]);
    }

    #[test]
    #[should_panic(expected = "key length (2) must be at least ciphertext length (3)")]
    fn test_otp_decrypt_rejects_short_key() {
        otp_decrypt(&[5, 7, 9], &[4, 5]);
    }
}
