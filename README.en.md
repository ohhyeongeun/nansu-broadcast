[한국어](README.md) | [English](README.en.md) | [简体中文](README.zh.md)

# nansu-broadcast · Numbers-Station Cipher Play Tool

A Python program for **creating and solving numbers-station-style ciphertexts** like "page 459 no. 35, page 913 no. 55…".
From Cold War hand ciphers (code tables, straddling checkerboard, chain addition, one-time pad) to modern cryptography
(Argon2id, AES-256-GCM, ChaCha20-Poly1305, X25519 + ML-KEM-768 hybrid public key),
and hiding in images (PNG) and sound (WAV), **layers can be chosen and chained together**.

> **For education and hobby use.** This is a tool made for learning the history and principles of cryptography by handling them directly, and for playing at decoding with friends.
> The modern cryptography layers use vetted libraries, but this program itself has not undergone a security audit. For secrets that really must be kept, use a vetted tool such as Signal or age.
> This program does not transmit radio waves. Transmitting a generated WAV over actual radio requires permission, which varies by country.

## What It Can Do

```
text ─▶ [encoding] ─▶ [hand cipher] ─▶ [modern crypto] ─▶ [packaging/transmission]
         jamo code table  one-time pad    Argon2id+AEAD      page/no. broadcast text
         checkerboard     chain addition  X25519+ML-KEM      5-digit group message
         + phrasebook                                       PNG hiding / MFSK WAV
```

Any layer can be omitted or included, and when receiving, the same layers are traversed in reverse.
**Fake broadcasts (random numbers)** that look real can also be made in the same format.

## Installation

```bash
git clone https://github.com/ohhyeongeun/nansu-broadcast
cd nansu-broadcast
python -m pip install -e .        # 'nansu' 명령이 생깁니다
# 또는: python -m pip install -r requirements.txt  후  python -m nansu ...
```

Python 3.10 or higher. Libraries used: `cryptography`, `argon2-cffi`, `Pillow`, `reedsolo`.

## Quick Try

### 1. Hand cipher only: page/no. broadcast text

```bash
nansu send "내일 오후 3시 15분에 도서관 앞에서 만납시다." \
  --hand seed --seed 8402917365 --call-sign 604 --sheet 해독표.txt
```

```
지금부터 15호 탐사대원들을 위한 원격교육대학 물리 복습과제를 알려드리겠습니다.

호출부호 604. 25묶음.
965페지 39번, 352페지 21번, 972페지 03번, 178페지 78번, 490페지 15번, ...
검사 09922.

다시 한번 반복하겠습니다.
...
이상으로 15호 탐사대원들을 위한 원격교육대학 물리 복습과제를 마치겠습니다.
```

Receiving side:

```bash
nansu receive --hand seed --seed 8402917365 --in 방송.txt
# 내일 오후 3시 15분에 도서관 앞에서 만납시다.
```

`해독표.txt` contains the order, seed number, and code table needed to solve by hand. Only the recipient should have it.

### 2. Real one-time pad + checkerboard + phrasebook

```bash
nansu send "내일 오후 3시에 도서관에서 만납시다." \
  --hand otp --encoding checkerboard --phrasebook default --sheet 해독표.txt > 방송.txt
nansu receive --hand otp --encoding checkerboard --phrasebook default --sheet 해독표.txt --in 방송.txt
```

The pad is newly generated each time with the operating system's secure random numbers (`secrets`) and written in the decoding sheet in 5-digit groups.
An **indicator group** telling which pad sheet it is goes out with the broadcast unencrypted.

### 3. Reference numbers as key + passphrase lock + hiding in an image

```bash
export NANSU_PW='긴 열쇠 문장을 여기에'
nansu send "내일 오후 3시 15분에 도서관 앞에서 만납시다." \
  --hand refs --ref "2019가합1234" --ref "77쪽 12행" \
  --lock passphrase --passphrase-env NANSU_PW \
  --cover 사진.png --out 숨김.png

nansu receive --hand refs --ref "2019가합1234" --ref "77쪽 12행" \
  --lock passphrase --passphrase-env NANSU_PW --image 숨김.png
```

If `--passphrase-env` is omitted, it asks in the terminal (so the key is not written on the command line).

### 4. Post-quantum hybrid public key + sound file

```bash
nansu keygen 친구                      # 친구.key(개인키), 친구.pub(공개키)
nansu send "짧은 시험 방송" --lock pubkey --to 친구.pub --wav --out 방송.wav
nansu receive --lock pubkey --key 친구.key --wav 방송.wav
```

### 5. Other commands

```bash
nansu dummy --groups 30              # 같은 형식의 가짜 방송
nansu table --encoding checkerboard  # 체커보드 표 보기
nansu keystream --seed 12345 -n 20   # 사슬덧셈 난수 보기 → 35798826760833681694
nansu capacity 사진.png              # 그림에 숨길 수 있는 바이트 수
nansu send --help                    # 모든 선택지
```

## What Each Layer Protects and Does Not Protect

| Layer | What it does | What it protects | What it does not protect |
|---|---|---|---|
| Jamo code table | One syllable as three two-digit numbers for initial, medial, and final jamo | Nothing (only a key-shuffled substitution) | Weak against frequency analysis. Must be used with random-number addition |
| Straddling checkerboard | Common symbols in one digit, the rest in two | Digit string about 15% shorter, frequencies somewhat flattened | By itself, not a cipher |
| Phrasebook | A set phrase as a single 4-digit number | Shortens length | The same phrase becomes the same number (must be masked by random-number addition) |
| Chain addition (`seed`, `refs`) | Extends a short seed number into a long random sequence, added mod 10 | The fun of hand computation | **Not secure.** If the seed is guessed or part of the plaintext is known, the rest can be computed. If the reference numbers are public material, the key is public too |
| One-time pad (`otp`) | Adds secure random numbers mod 10 | Theoretically unbreakable when the random numbers are truly random, as long as the plaintext, secret, and used **exactly once** | Collapses if the same pad is used twice (see test code `test_pad_reuse_leaks`). Cannot prevent digit substitution. Safely handing over the pad is up to people |
| Header/check digits | Call sign, number of groups, column-sum check digits | Catches a single digit transcribed wrong | Cannot catch deliberate alteration |
| Passphrase (`--lock passphrase`) | Derives a key with Argon2id (64 MiB, 3 iterations) for AES-256-GCM or ChaCha20-Poly1305 | Content concealment + **substitution detection** (authentication tag) | Short, easy passphrases can be guessed. Message length is revealed |
| Hybrid public key (`--lock pubkey`) | Puts X25519 and ML-KEM-768 secrets together into HKDF to derive a key | The key is protected if either one holds (quantum-computer readiness) | Cannot prove who sent it (no signature). Ciphertext grows to about 1.2 KB |
| PNG hiding | Stored in the least significant bits of RGB values, optional scattering key | Looks like an ordinary image | Can be caught by statistical analysis (steganalysis). **Disappears with JPEG conversion, messenger/SNS recompression, or resizing.** Protection is provided by the encryption layer |
| MFSK WAV | 16-tone sound + Reed–Solomon error correction | Recovers from noise and partial dropouts | Cannot prevent forgery. If heard, it is a machine sound and is not hidden |
| Fake broadcast | Random numbers in the same format | Makes it hard to guess the real one just from when and how often broadcasts were sent | Unrelated to content protection |

## How It Works in Detail

### Encoding

- **Jamo code table**: 30 consonants (including double final consonants), 21 vowels, (space), (none: no final consonant), (phrasebook),
  digits, and `. , ? ! -` — 69 symbols in total, each given one number from 00–99. Which number is given is
  shuffled by the `--codebook-key` number. Even with no final consonant, the (none) code is written, so one character is always 6 digits.
- **Straddling checkerboard**: Adapted the VIC cipher's checkerboard to Hangul jamo. Of the 10 digits, 4 are
  one-digit symbols (space)·(none)·ㅇ·ㅏ, and 6 are row heads. Digits are written doubled
  between (digit) markers (3 → 33).
- **Phrasebook**: `--phrasebook default` is an example of 30 ordinary phrases such as weather and appointments.
  To make your own, provide JSON like `{"4자리 번호": "문구"}` as in `examples/phrases.example.json`.

### Chain Addition

From the seed number `d0 d1 … d(n-1)`, the ones digit of the sum of two adjacent digits is continually appended.
`12345 → 3 5 7 9 8 8 2 6 7 6 …`. `--hand refs` extracts only the digits from reference numbers (case numbers, page numbers, etc.),
concatenates them in order, and uses that as the seed number. The order is also part of the key.

### Broadcast Format

```
호출부호 604. 25묶음.          ← 머리말 (암호화 안 됨)
지표군 98164.                  ← 일회용 난수표일 때만
96539 35221 97203 …            ← 본문 5자리 묶음 (script에서는 965페지 39번 …)
검사 09927.                    ← 묶음들을 세로로 자리마다 더한 일의 자리
```

When receiving, if the number of groups and check digits do not match, it lets you know (skip with `--no-verify`).
Bytes that have passed through the modern cryptography layer can be broadcast in the same format by writing one byte as three digits (000–255).

### Modern Cryptography Format

There is no home-made cryptographic algorithm. Everything is assembled from `cryptography` and `argon2-cffi` implementations.

```
암호문 열쇠: "NANSU" | 판 1 | 'P' | 알고리즘 | Argon2 매개변수 | 소금 16 | nonce 12 | 암호문+태그
공개키:     "NANSU" | 판 1 | 'H' | 알고리즘 | X25519 임시 공개키 32 | ML-KEM 암호문 1088 | nonce 12 | 암호문+태그
```

The entire header is bound as additional authenticated data (AAD), so if parameters are substituted, it will not decrypt.
The hybrid method is the same idea as TLS's X25519MLKEM768 or X-Wing, but it is not a byte-for-byte identical implementation of those standards,
so it is not compatible with other programs.

### What Was Not Included

- **Fully homomorphic encryption (FHE)**: A technology for computing on ciphertext, so it does not fit this tool's purpose of conveying messages.
- **Ascon (lightweight cryptography), KpqC (SMAUG-T, NTRU+, etc.)**: Not included because no widely used and steadily maintained Python library
  could be found. This is because of the principle of not including home-made cryptography.
- **Radio transmission**: Not done.

## Tests

```bash
python -m unittest -v
```

Checks jamo decomposition of each character, chain-addition values, two encodings × with/without phrasebook, three hand ciphers,
two modern cryptography modes × two algorithms, image hiding, recovery of noise-mixed sound, and all layer combinations
(100 or more) by sending and receiving and verifying the original comes out unchanged. It also shows, through tests, the weaknesses of wrong keys, substitution,
JPEG recompression, and pad reuse.

## Background

A numbers station is a broadcast that reads out numbers over shortwave radio, a one-way communication method so that who the recipient is is not revealed.
In 2016 there were reports that a broadcast in the form of "remote education university review assignments for the ○○ expedition members" had reappeared on Pyongyang Broadcasting, and this program's broadcast-text form
imitates that. The name and subject in the broadcast text can be changed with `--recipient` and `--subject`.

## License

MIT
