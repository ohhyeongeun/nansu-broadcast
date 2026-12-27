use std::collections::BTreeSet;
use std::path::Path;
use std::process::{Command, Stdio};

use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use tempfile::TempDir;

use nansu_broadcast::codebook::{keyed_shuffle, make_codebook, symbols, DEFAULT_CODEBOOK_KEY};
use nansu_broadcast::crypto_primitives::{argon2id_hash, x25519};
use nansu_broadcast::encoding::{make_encoder, Checkerboard, Encoder, JamoEncoder};
use nansu_broadcast::hangul::{compose, decompose};
use nansu_broadcast::modern::Argon2Params;
use nansu_broadcast::phrases::PhraseBook;
use nansu_broadcast::pipeline::{HandLayer, LockLayer, ReceiveOptions, SendOptions};
use nansu_broadcast::stego::{load_png, save_png, RawImage};
use nansu_broadcast::{audio, broadcast, chain, handcipher, modern, pipeline, stego};

const SAMPLE: &str = "내일 오후 3시 15분에 도서관 앞에서 만납시다. 날씨가 맑으면 좋겠네요!";

const FAST: Argon2Params = Argon2Params {
    time_cost: 1,
    memory_kib: 8 * 1024,
    parallelism: 1,
};

fn make_cover(path: &Path, width: usize, height: usize, rgba: bool, seed: u64) {
    let mut rng = StdRng::seed_from_u64(seed);
    let bpp = if rgba { 4 } else { 3 };
    let mut data = Vec::with_capacity(width * height * bpp);
    for y in 0..height {
        for x in 0..width {
            let r = ((x * 3) % 256).min(255) as u8;
            let g = ((y * 2) % 256).min(255) as u8;
            let b = ((x + y) % 256).min(255) as u8;
            data.push(r.saturating_add(rng.gen_range(0..=6)));
            data.push(g.saturating_add(rng.gen_range(0..=6)));
            data.push(b.saturating_add(rng.gen_range(0..=6)));
            if rgba {
                data.push(200);
            }
        }
    }
    let img = RawImage {
        width,
        height,
        has_alpha: rgba,
        data,
    };
    save_png(path, &img).unwrap();
}

// ============================================================================
// Hangul, Chain, Codebook, Encoding, HandCipher tests
// ============================================================================

#[test]
fn test_all_syllables_round_trip() {
    for cp in 0xAC00u32..0xD7A4u32 {
        let ch = char::from_u32(cp).unwrap();
        let (i, m, f) = decompose(ch).unwrap();
        assert_eq!(compose(i, m, f).unwrap(), ch);
    }
}

#[test]
fn test_hangul_example() {
    assert_eq!(decompose('닭').unwrap(), ('ㄷ', 'ㅏ', Some('ㄺ')));
    assert_eq!(decompose('가').unwrap(), ('ㄱ', 'ㅏ', None));
}

#[test]
fn test_chain_known_vector_and_stability() {
    assert_eq!(chain::keystream("12345", 10).unwrap(), "3579882676");
    let long = chain::keystream("9081726354", 10_000).unwrap();
    assert_eq!(long.len(), 10_000);
    assert_eq!(&long[..50], chain::keystream("9081726354", 50).unwrap());
    assert_eq!(
        chain::seed_from_refs(["2019가합1234", "77-12"]),
        "201912347712"
    );
    assert!(chain::keystream("123", 5).is_err());
}

#[test]
fn test_codebook_bijection_and_determinism() {
    let a = make_codebook("5551234567").unwrap();
    let b = make_codebook("5551234567").unwrap();
    assert_eq!(a.to_code, b.to_code);
    let unique: BTreeSet<_> = a.to_code.values().collect();
    assert_eq!(unique.len(), symbols().len());
    let c = make_codebook("5551234568").unwrap();
    assert_ne!(a.to_code, c.to_code);

    let items: Vec<usize> = (0..100).collect();
    let mut shuffled = keyed_shuffle(&items, "00000").unwrap();
    shuffled.sort();
    assert_eq!(shuffled, items);
}

#[test]
fn test_encoding_round_trip_both_encoders() {
    let texts = [
        SAMPLE,
        "가",
        "닭볶음탕 2인분, 맞죠?",
        "뷁 쀍 똠얌꿍 - 끝.",
        "2026년 12월 17일",
        "띄어쓰기   여러   번",
    ];
    let pb = PhraseBook::default_book();
    let encs = [
        make_encoder("jamo", "1234567").unwrap(),
        make_encoder("checkerboard", "1234567").unwrap(),
    ];
    for enc in &encs {
        for t in texts {
            let expect = t.split_whitespace().collect::<Vec<_>>().join(" ");
            for phrases in [None, Some(&pb)] {
                let raw = enc.encode(t, phrases).unwrap();
                let digits = enc.pad(&raw, 5);
                assert_eq!(digits.len() % 5, 0);
                assert_eq!(enc.decode(&digits, phrases).unwrap(), expect);
            }
        }
    }
}

#[test]
fn test_checkerboard_and_phrasebook_properties() {
    let jamo = Encoder::Jamo(JamoEncoder::new(make_codebook(DEFAULT_CODEBOOK_KEY).unwrap()));
    let cb = Encoder::Checkerboard(Checkerboard::new(DEFAULT_CODEBOOK_KEY).unwrap());
    assert!(cb.encode(SAMPLE, None).unwrap().len() < jamo.encode(SAMPLE, None).unwrap().len());

    let pb = PhraseBook::default_book();
    assert!(jamo.encode(SAMPLE, Some(&pb)).unwrap().len() < jamo.encode(SAMPLE, None).unwrap().len());

    let cb2 = Encoder::Checkerboard(Checkerboard::new("8675309").unwrap());
    assert_eq!(cb2.encode(" ", None).unwrap().len(), 0);
    assert_eq!(cb2.encode("아", None).unwrap().len(), 3);

    assert!(jamo.encode("hello", None).is_err());

    let d = jamo.encode("내일", Some(&pb)).unwrap();
    assert!(jamo.decode(&d, None).is_err());
}

#[test]
fn test_hand_cipher_seed_and_otp() {
    for name in ["jamo", "checkerboard"] {
        let enc = make_encoder(name, "24681357").unwrap();
        let c = handcipher::encrypt_with_seed(SAMPLE, "73950284611", &enc, None).unwrap();
        assert_eq!(
            handcipher::decrypt_with_seed(&c, "73950284611", &enc, None).unwrap(),
            SAMPLE
        );
    }

    let enc = make_encoder("jamo", DEFAULT_CODEBOOK_KEY).unwrap();
    let c = handcipher::encrypt_with_seed(SAMPLE, "73950284611", &enc, None).unwrap();
    if let Ok(out) = handcipher::decrypt_with_seed(&c, "73950284612", &enc, None) {
        assert_ne!(out, SAMPLE);
    }

    let cb = make_encoder("checkerboard", DEFAULT_CODEBOOK_KEY).unwrap();
    let (c1, pad1) = handcipher::encrypt_with_pad(SAMPLE, &cb, None, None).unwrap();
    let (c2, pad2) = handcipher::encrypt_with_pad(SAMPLE, &cb, None, None).unwrap();
    assert_eq!(
        handcipher::decrypt_with_pad(&c1, &pad1.digits, &cb, None).unwrap(),
        SAMPLE
    );
    assert_ne!(pad1.digits, pad2.digits);
    assert_ne!(c1, c2);
    assert_eq!(pad1.digits.len(), c1.len());

    // Pad reuse leaks difference of plaintexts
    let (r1, pad) = handcipher::encrypt_with_pad("가나다라마바", &enc, None, None).unwrap();
    let (r2, _) = handcipher::encrypt_with_pad("가나다라마사", &enc, None, Some(pad)).unwrap();
    let p1 = enc.pad(&enc.encode("가나다라마바", None).unwrap(), 5);
    let p2 = enc.pad(&enc.encode("가나다라마사", None).unwrap(), 5);
    let n = p1.len().min(p2.len()) - 5;
    assert_eq!(
        &handcipher::sub_mod10(&r1, &r2).unwrap()[..n],
        &handcipher::sub_mod10(&p1, &p2).unwrap()[..n]
    );
}

// ============================================================================
// Broadcast tests
// ============================================================================

#[test]
fn test_broadcast_round_trip_and_errors() {
    let body = "45935913551358625702";
    assert_eq!(broadcast::check_group("1234511111").unwrap(), "23456");

    let msg = broadcast::Message::new(body)
        .with_call_sign(Some("527".to_string()))
        .with_indicator(Some("21878".to_string()));
    for style in ["script", "groups"] {
        let text = broadcast::render(&msg, style, "15호 탐사대원", "물리", 2).unwrap();
        let back = broadcast::parse(&text, true).unwrap();
        assert_eq!(back.body, body);
        assert_eq!(back.call_sign.as_deref(), Some("527"));
        assert_eq!(back.indicator.as_deref(), Some("21878"));
    }

    let script = broadcast::render(
        &broadcast::Message::new("45935"),
        "script",
        "15호 탐사대원",
        "물리",
        2,
    )
    .unwrap();
    assert!(script.contains("459페지 35번"));
    assert!(script.contains("다시 한번 반복하겠습니다."));
    assert!(script.contains("1묶음."));

    let groups_text = broadcast::render(&broadcast::Message::new(body), "groups", "", "", 1).unwrap();
    let broken = groups_text.replacen("45935", "45936", 1);
    assert!(broadcast::parse(&broken, true).is_err());
    assert_eq!(&broadcast::parse(&broken, false).unwrap().body[..5], "45936");

    let missing = groups_text.replacen("91355 ", "", 1);
    assert!(broadcast::parse(&missing, true).is_err());

    let all_bytes: Vec<u8> = (0u8..=255).collect();
    for data in [&[][..], &[0u8][..], &all_bytes[..], &[0xff, 0xff][..], b"ab"] {
        let d = broadcast::bytes_to_digits(data);
        assert_eq!(d.len() % 5, 0);
        assert_eq!(broadcast::digits_to_bytes(&d).unwrap(), data);
    }

    let d1 = broadcast::dummy(12, Some("301".to_string()), true).unwrap();
    let rendered = broadcast::render(&d1, "script", "15호 탐사대원", "물리", 2).unwrap();
    let back = broadcast::parse(&rendered, true).unwrap();
    assert_eq!(back.groups().unwrap().len(), 12);
    assert_eq!(back.check().unwrap(), d1.check().unwrap());
    let d2 = broadcast::dummy(12, None, true).unwrap();
    assert_ne!(d1.body, d2.body);
}

// ============================================================================
// Modern crypto + RFC test vectors
// ============================================================================

#[test]
fn test_rfc7748_x25519_vector() {
    // RFC 7748 Section 6.1 test vector
    let alice_priv: [u8; 32] = [
        0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d, 0x3c, 0x16, 0xc1, 0x72, 0x51, 0xb2, 0x66,
        0x45, 0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0, 0x99, 0x2a, 0xb1, 0x77, 0xfb, 0xa5, 0x1d, 0xb9,
        0x2c, 0x2a,
    ];
    let bob_pub: [u8; 32] = [
        0xde, 0x9e, 0xdb, 0x7d, 0x7b, 0x7d, 0xc1, 0xb4, 0xd3, 0x5b, 0x61, 0xc2, 0xec, 0xe4, 0x35,
        0x37, 0x3f, 0x83, 0x43, 0xc8, 0x5b, 0x78, 0x67, 0x4d, 0xad, 0xfc, 0x7e, 0x14, 0x6f, 0x88,
        0x2b, 0x4f,
    ];
    let expected: [u8; 32] = [
        0x4a, 0x5d, 0x9d, 0x5b, 0xa4, 0xce, 0x2d, 0xe1, 0x72, 0x8e, 0x3b, 0xf4, 0x80, 0x35, 0x0f,
        0x25, 0xe0, 0x7e, 0x21, 0xc9, 0x47, 0xd1, 0x9e, 0x33, 0x76, 0xf0, 0x9b, 0x3c, 0x1e, 0x16,
        0x17, 0x42,
    ];
    assert_eq!(x25519(&alice_priv, &bob_pub), expected);
}

#[test]
fn test_argon2id_deterministic_and_sensitive() {
    let h1 = argon2id_hash(b"password", b"somesalt12345678", 1, 64, 1, 32).unwrap();
    let h2 = argon2id_hash(b"password", b"somesalt12345678", 1, 64, 1, 32).unwrap();
    let h3 = argon2id_hash(b"passworD", b"somesalt12345678", 1, 64, 1, 32).unwrap();
    assert_eq!(h1, h2);
    assert_ne!(h1, h3);
    assert_eq!(h1.len(), 32);
}

#[test]
fn test_modern_passphrase_and_tamper() {
    let data = "비밀 아닌 시험 문장입니다. 1234".as_bytes();
    for alg in ["aes-256-gcm", "chacha20-poly1305"] {
        let blob = modern::seal_with_passphrase(data, "옳은 열쇠 문장", alg, FAST).unwrap();
        assert_eq!(
            modern::open_sealed(&blob, Some("옳은 열쇠 문장"), None).unwrap(),
            data
        );
        assert!(modern::describe(&blob).unwrap().contains(alg));
    }

    let blob = modern::seal_with_passphrase(data, "a", "chacha20-poly1305", FAST).unwrap();
    assert!(modern::open_sealed(&blob, Some("b"), None).is_err());

    for pos in [blob.len() - 1, 20, 8] {
        let mut t = blob.clone();
        t[pos] ^= 1;
        assert!(modern::open_sealed(&t, Some("a"), None).is_err());
    }

    let blob2 = modern::seal_with_passphrase(data, "a", "chacha20-poly1305", FAST).unwrap();
    assert_ne!(blob, blob2);

    assert_eq!(modern::dearmor(&modern::armor(&blob)).unwrap(), blob);
    assert!(modern::open_sealed(b"hello world", Some("a"), None).is_err());
    assert!(modern::open_sealed(&blob[..30], Some("a"), None).is_err());
}

#[test]
fn test_modern_hybrid_x25519_mlkem768() {
    let data = "비밀 아닌 시험 문장입니다. 1234".as_bytes();
    let (priv_key, pub_key) = modern::generate_keypair();
    assert_eq!(pub_key.len(), modern::PUB_LEN);
    assert_eq!(priv_key.len(), modern::PRIV_LEN);

    for alg in ["aes-256-gcm", "chacha20-poly1305"] {
        let blob = modern::seal_to_public_key(data, &pub_key, alg).unwrap();
        assert_eq!(
            modern::open_sealed(&blob, None, Some(&priv_key)).unwrap(),
            data
        );
    }

    let (other_priv, _) = modern::generate_keypair();
    let blob = modern::seal_to_public_key(data, &pub_key, "chacha20-poly1305").unwrap();
    assert!(modern::open_sealed(&blob, None, Some(&other_priv)).is_err());

    let mut tampered = blob.clone();
    tampered[8 + 32 + 100] ^= 1;
    assert!(modern::open_sealed(&tampered, None, Some(&priv_key)).is_err());

    assert_eq!(
        modern::key_from_text(&modern::key_to_text(&priv_key, "private"), "private").unwrap(),
        priv_key
    );
    assert_eq!(
        modern::key_from_text(&modern::key_to_text(&pub_key, "public"), "public").unwrap(),
        pub_key
    );
    assert!(modern::key_from_text(&modern::key_to_text(&pub_key, "public"), "private").is_err());
}

// ============================================================================
// Stego & Audio carrier tests
// ============================================================================

#[test]
fn test_stego_rgb_rgba_scatter_capacity() {
    let dir = TempDir::new().unwrap();
    let blob = modern::seal_with_passphrase(
        &b"hidden message ".repeat(20),
        "k",
        "chacha20-poly1305",
        FAST,
    )
    .unwrap();

    for rgba in [false, true] {
        let cover = dir.path().join(if rgba { "c_rgba.png" } else { "c_rgb.png" });
        let out = dir.path().join(if rgba { "o_rgba.png" } else { "o_rgb.png" });
        make_cover(&cover, 160, 120, rgba, 0);
        stego::embed(&cover, &blob, &out, None, false).unwrap();
        assert_eq!(stego::extract(&out, None).unwrap(), blob);

        let a = load_png(&cover).unwrap();
        let b = load_png(&out).unwrap();
        assert_eq!(a.has_alpha, b.has_alpha);
        let max_diff = a
            .data
            .iter()
            .zip(b.data.iter())
            .map(|(&x, &y)| x.abs_diff(y))
            .max()
            .unwrap();
        assert!(max_diff <= 1);
        if rgba {
            for (pa, pb) in a.data.chunks_exact(4).zip(b.data.chunks_exact(4)) {
                assert_eq!(pa[3], pb[3]);
            }
        }
    }

    // Scatter key
    let cover = dir.path().join("cs.png");
    let out = dir.path().join("os.png");
    make_cover(&cover, 160, 120, false, 1);
    stego::embed(&cover, &blob, &out, Some("흩뿌리기"), false).unwrap();
    assert_eq!(stego::extract(&out, Some("흩뿌리기")).unwrap(), blob);
    assert!(stego::extract(&out, None).is_err());
    assert!(stego::extract(&out, Some("다른 열쇠")).is_err());

    // Non-PNG output rejected
    assert!(stego::embed(&cover, &blob, dir.path().join("o.jpg"), None, false).is_err());

    // Capacity
    let small = dir.path().join("small.png");
    make_cover(&small, 10, 10, false, 2);
    assert_eq!(stego::capacity(&small).unwrap(), 10 * 10 * 3 / 8 - 8);
    assert!(stego::embed(&small, &blob, dir.path().join("o_small.png"), None, false).is_err());

    // Plain refused by default
    assert!(stego::embed(&cover, b"plain text", dir.path().join("op.png"), None, false).is_err());
    stego::embed(&cover, b"plain text", dir.path().join("op.png"), None, true).unwrap();
    assert_eq!(
        stego::extract(dir.path().join("op.png"), None).unwrap(),
        b"plain text"
    );

    // No payload
    assert!(stego::extract(&cover, None).is_err());
}

#[test]
fn test_audio_clean_noisy_burst_and_errors() {
    let dir = TempDir::new().unwrap();
    let wav = dir.path().join("t.wav");

    let mut two_blocks: Vec<u8> = (0u8..=255).collect();
    two_blocks.extend(0u8..=255);
    for data in [&[][..], b"x", &two_blocks[..]] {
        audio::encode_wav(data, &wav, audio::DEFAULT_ECC).unwrap();
        assert_eq!(audio::decode_wav(&wav).unwrap(), data);
    }

    // Noise + 6 completely destroyed symbols recovered by Reed-Solomon
    let data = "잡음 속에서도 살아남는 방송".as_bytes().repeat(4);
    audio::encode_wav(&data, &wav, 32).unwrap();
    let samples = audio::read_samples(&wav).unwrap();
    let mut rng = StdRng::seed_from_u64(7);
    let mut noisy: Vec<f64> = samples
        .iter()
        .map(|&x| {
            // Simple Box-Muller Gaussian(0, 0.3)
            let u1: f64 = rng.gen_range(1e-9..1.0);
            let u2: f64 = rng.gen_range(0.0..1.0);
            let g = (-2.0 * u1.ln()).sqrt() * (2.0 * std::f64::consts::PI * u2).cos();
            x + 0.3 * g
        })
        .collect();
    for k in 0..6 {
        let start = (audio::PREAMBLE.len() + 120 + k * 41) * audio::SYMBOL_SAMPLES;
        for i in start..start + audio::SYMBOL_SAMPLES {
            noisy[i] = rng.gen_range(-1.0..1.0);
        }
    }
    assert_eq!(audio::decode_samples(&noisy).unwrap(), data);

    // Too many errors
    let d50 = vec![b'a'; 50];
    audio::encode_wav(&d50, &wav, 4).unwrap();
    let mut s = audio::read_samples(&wav).unwrap();
    let mut rng2 = StdRng::seed_from_u64(3);
    for k in 0..30 {
        let start = (audio::PREAMBLE.len() + 90 + k * 3) * audio::SYMBOL_SAMPLES;
        for i in start..start + audio::SYMBOL_SAMPLES {
            s[i] = rng2.gen_range(-1.0..1.0);
        }
    }
    if let Ok(out) = audio::decode_samples(&s) {
        assert_ne!(out, d50);
    }

    // Truncated
    audio::encode_wav(&b"hello".repeat(30), &wav, 32).unwrap();
    let s = audio::read_samples(&wav).unwrap();
    assert!(audio::decode_samples(&s[..s.len() / 2]).is_err());
}

// ============================================================================
// Pipeline all-combinations test (100+ combos) + CLI subprocess tests
// ============================================================================

#[test]
fn test_pipeline_all_combinations() {
    let dir = TempDir::new().unwrap();
    let cover = dir.path().join("cover.png");
    make_cover(&cover, 220, 200, false, 0);
    let (priv_key, pub_key) = modern::generate_keypair();
    let pb = PhraseBook::default_book();

    let mut hands: Vec<Option<HandLayer>> = vec![None];
    for method in ["seed", "refs", "otp"] {
        for encoding in ["jamo", "checkerboard"] {
            for use_pb in [false, true] {
                let mut h = HandLayer::new(method);
                h.encoding = encoding.to_string();
                h.seed = Some("8402917365".to_string());
                h.refs = vec!["2019가합1234".to_string(), "77쪽 12행".to_string()];
                h.codebook_key = "1618033988".to_string();
                h.phrases = if use_pb { Some(pb.clone()) } else { None };
                hands.push(Some(h));
            }
        }
    }

    let locks: Vec<(Option<LockLayer>, Option<LockLayer>)> = vec![
        (None, None),
        (
            Some(LockLayer {
                passphrase: Some("열쇠 문장".to_string()),
                argon2: FAST,
                ..Default::default()
            }),
            Some(LockLayer {
                passphrase: Some("열쇠 문장".to_string()),
                ..Default::default()
            }),
        ),
        (
            Some(LockLayer {
                public_key: Some(pub_key.clone()),
                alg: "aes-256-gcm".to_string(),
                ..Default::default()
            }),
            Some(LockLayer {
                private_key: Some(priv_key.clone()),
                ..Default::default()
            }),
        ),
    ];

    let mut count = 0usize;
    for hand_tpl in &hands {
        for (lock_s, lock_r) in &locks {
            for output in ["script", "groups", "armor", "plain", "image", "wav"] {
                if output == "armor" && lock_s.is_none() {
                    continue;
                }
                if (output == "image" || output == "wav")
                    && lock_s.is_none()
                    && hand_tpl.is_none()
                {
                    continue;
                }
                if (output == "script" || output == "groups")
                    && lock_s.is_none()
                    && hand_tpl.is_none()
                {
                    continue;
                }
                if output == "plain" && lock_s.is_some() {
                    continue;
                }
                if output == "wav" && lock_s.as_ref().is_some_and(|l| l.public_key.is_some()) {
                    continue;
                }
                let ext = if output == "wav" { "wav" } else { "png" };
                let out_path = dir.path().join(format!("o{count}.{ext}"));
                let out_str = out_path.to_string_lossy().to_string();
                let res = pipeline::send(
                    SAMPLE,
                    SendOptions {
                        hand: hand_tpl.clone(),
                        lock: lock_s.clone(),
                        output: output.to_string(),
                        cover: Some(cover.to_string_lossy().to_string()),
                        out_path: Some(out_str.clone()),
                        call_sign: Some("604".to_string()),
                        ..Default::default()
                    },
                )
                .unwrap();

                let mut hand_r = hand_tpl.clone();
                if let Some(hr) = hand_r.as_mut() {
                    if hr.method == "otp" {
                        hr.pad_digits =
                            Some(pipeline::pad_from_sheet(res.sheet.as_deref().unwrap()).unwrap());
                    }
                }
                let got = pipeline::receive(ReceiveOptions {
                    text_in: res.text_out,
                    image: if output == "image" {
                        Some(out_str.clone())
                    } else {
                        None
                    },
                    wav: if output == "wav" {
                        Some(out_str)
                    } else {
                        None
                    },
                    hand: hand_r,
                    lock: lock_r.clone(),
                    ..Default::default()
                })
                .unwrap();

                let expect = if hand_tpl.is_none() {
                    SAMPLE.to_string()
                } else {
                    SAMPLE.split_whitespace().collect::<Vec<_>>().join(" ")
                };
                assert_eq!(got, expect);
                count += 1;
            }
        }
    }
    assert!(count > 100, "expected >100 combinations, ran {count}");

    // Hybrid into WAV
    let wav_path = dir.path().join("k.wav").to_string_lossy().to_string();
    let mut h = HandLayer::new("seed");
    h.seed = Some("55501234567".to_string());
    pipeline::send(
        "짧은 시험",
        SendOptions {
            hand: Some(h.clone()),
            lock: Some(LockLayer {
                public_key: Some(pub_key),
                ..Default::default()
            }),
            output: "wav".to_string(),
            out_path: Some(wav_path.clone()),
            ..Default::default()
        },
    )
    .unwrap();
    let got = pipeline::receive(ReceiveOptions {
        wav: Some(wav_path),
        hand: Some(h),
        lock: Some(LockLayer {
            private_key: Some(priv_key),
            ..Default::default()
        }),
        ..Default::default()
    })
    .unwrap();
    assert_eq!(got, "짧은 시험");

    // Sealed needs key
    let s_png = dir.path().join("s.png").to_string_lossy().to_string();
    pipeline::send(
        SAMPLE,
        SendOptions {
            lock: Some(LockLayer {
                passphrase: Some("x".to_string()),
                argon2: FAST,
                ..Default::default()
            }),
            output: "image".to_string(),
            cover: Some(cover.to_string_lossy().to_string()),
            out_path: Some(s_png.clone()),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(pipeline::receive(ReceiveOptions {
        image: Some(s_png),
        ..Default::default()
    })
    .is_err());
}

#[test]
fn test_cli_end_to_end() {
    let bin = env!("CARGO_BIN_EXE_nansu");
    let dir = TempDir::new().unwrap();

    // 1. OTP + checkerboard + phrasebook + script
    let send_out = Command::new(bin)
        .current_dir(dir.path())
        .args([
            "send",
            SAMPLE,
            "--hand",
            "otp",
            "--encoding",
            "checkerboard",
            "--phrasebook",
            "default",
            "--sheet",
            "sheet.txt",
            "--call-sign",
            "331",
        ])
        .output()
        .unwrap();
    assert!(send_out.status.success(), "{}", String::from_utf8_lossy(&send_out.stderr));
    let broadcast_txt = String::from_utf8(send_out.stdout).unwrap();
    assert!(broadcast_txt.contains("페지"));

    let mut recv = Command::new(bin)
        .current_dir(dir.path())
        .args([
            "receive",
            "--hand",
            "otp",
            "--encoding",
            "checkerboard",
            "--phrasebook",
            "default",
            "--sheet",
            "sheet.txt",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    use std::io::Write;
    recv.stdin
        .take()
        .unwrap()
        .write_all(broadcast_txt.as_bytes())
        .unwrap();
    let recv_out = recv.wait_with_output().unwrap();
    assert!(recv_out.status.success());
    assert_eq!(
        String::from_utf8(recv_out.stdout).unwrap().trim(),
        SAMPLE.split_whitespace().collect::<Vec<_>>().join(" ")
    );

    // 2. keygen + pubkey armor
    let kg = Command::new(bin)
        .current_dir(dir.path())
        .args(["keygen", "me"])
        .output()
        .unwrap();
    assert!(kg.status.success());

    let armored = Command::new(bin)
        .current_dir(dir.path())
        .args(["send", SAMPLE, "--lock", "pubkey", "--to", "me.pub", "--format", "armor"])
        .output()
        .unwrap();
    assert!(armored.status.success());
    let armor_str = String::from_utf8(armored.stdout).unwrap();
    assert!(armor_str.contains("BEGIN NANSU MESSAGE"));

    let mut recv2 = Command::new(bin)
        .current_dir(dir.path())
        .args(["receive", "--lock", "pubkey", "--key", "me.key"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    recv2
        .stdin
        .take()
        .unwrap()
        .write_all(armor_str.as_bytes())
        .unwrap();
    let recv2_out = recv2.wait_with_output().unwrap();
    assert!(recv2_out.status.success());
    assert_eq!(String::from_utf8(recv2_out.stdout).unwrap().trim(), SAMPLE);

    // 3. dummy, keystream, table, capacity
    let dummy_out = Command::new(bin)
        .args(["dummy", "--groups", "5"])
        .output()
        .unwrap();
    assert!(String::from_utf8(dummy_out.stdout).unwrap().contains("검사"));

    let ks_out = Command::new(bin)
        .args(["keystream", "--seed", "12345", "-n", "10"])
        .output()
        .unwrap();
    assert_eq!(
        String::from_utf8(ks_out.stdout).unwrap().trim(),
        "3579882676"
    );

    let tbl_out = Command::new(bin)
        .args(["table", "--encoding", "checkerboard"])
        .output()
        .unwrap();
    assert!(String::from_utf8(tbl_out.stdout).unwrap().contains("체커보드"));

    let cover = dir.path().join("cap.png");
    make_cover(&cover, 20, 20, false, 0);
    let cap_out = Command::new(bin)
        .args(["capacity", &cover.to_string_lossy()])
        .output()
        .unwrap();
    assert!(String::from_utf8(cap_out.stdout).unwrap().contains("142 바이트"));
}
