# nansu-broadcast (Rust CLI)

High-performance Rust port of [nansu-broadcast](../README.en.md) with full CLI and wire-format parity across all layers:

- **Hangul & Encoding**: 11,172-syllable decomposition/composition, 69-symbol keyed jamo codebook, straddling checkerboard, and 4-digit phrasebook (`default` or custom JSON)
- **Hand Ciphers**: chain addition (`seed` / `refs`) and OS-CSPRNG one-time pad (`otp`) with decode sheets
- **Broadcast Format**: 5-digit groups, `페지/번` script rendering & parsing, column-sum check digits, dummy traffic, byte↔digit framing
- **Modern Cryptography**: RFC 9106 Argon2id + AES-256-GCM / ChaCha20-Poly1305 (`ring`), plus X25519 + FIPS 203 ML-KEM-768 hybrid public-key encryption with HKDF-SHA256 & AAD-bound headers
- **Carriers**: lossless PNG RGB/RGBA LSB steganography with optional ChaCha20 scatter key (`flate2` + `crc32fast`), and 16-tone MFSK 8 kHz 16-bit WAV with Reed-Solomon `GF(2^8)` ECC & Goertzel demodulation

## Build & Test

```bash
cargo test
cargo build --release
```

## Usage

```bash
# Hand cipher broadcast script
nansu send "내일 오후 3시 15분에 도서관 앞에서 만납시다." \
  --hand seed --seed 8402917365 --call-sign 604 --sheet sheet.txt

# One-time pad + checkerboard + phrasebook
nansu send "내일 오후 3시에 도서관에서 만납시다." \
  --hand otp --encoding checkerboard --phrasebook default --sheet sheet.txt

# Hybrid post-quantum public key + armor / WAV
nansu keygen friend
nansu send "짧은 시험 방송" --lock pubkey --to friend.pub --format armor
nansu send "짧은 시험 방송" --lock pubkey --to friend.pub --wav --out broadcast.wav
nansu receive --lock pubkey --key friend.key --wav broadcast.wav

# Utilities
nansu dummy --groups 20
nansu keystream --seed 12345 -n 20
nansu table --encoding checkerboard
nansu capacity cover.png
```
