"""현대 암호 층.

직접 만든 암호는 하나도 없습니다. 검증된 라이브러리만 조립합니다.

- 암호문 열쇠(패스프레이즈) 모드: Argon2id(argon2-cffi)로 열쇠를 뽑고,
  AES-256-GCM 또는 ChaCha20-Poly1305(cryptography)로 인증 암호화합니다.
- 공개키 모드(혼합, 양자내성): 받는 사람 공개키는 X25519 + ML-KEM-768 두 개입니다.
  보내는 쪽이 매번 새 X25519 열쇠쌍으로 키 합의를 하고, ML-KEM-768로 비밀값을
  캡슐화한 뒤, 두 비밀값을 함께 HKDF-SHA256에 넣어 열쇠를 뽑습니다. 둘 중 하나만
  버텨도 열쇠가 지켜지도록 한 방식입니다 (TLS의 X25519MLKEM768, X-Wing과 같은 생각).
  다만 그 표준들과 바이트 단위로 같은 구현은 아닙니다.

머리말(헤더) 전체를 추가 인증 데이터(AAD)로 묶으므로 매개변수를 바꿔치기하면 풀리지 않습니다.
"""

from __future__ import annotations

import base64
import os
import struct
from dataclasses import dataclass

from argon2.exceptions import HashingError
from argon2.low_level import Type, hash_secret_raw
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import mlkem
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

MAGIC = b"NANSU"
VERSION = 1
MODE_PASSPHRASE = ord("P")
MODE_HYBRID = ord("H")

ALGS = {"aes-256-gcm": 1, "chacha20-poly1305": 2}
ALG_NAMES = {v: k for k, v in ALGS.items()}

NONCE_LEN = 12
SALT_LEN = 16
KEY_LEN = 32

ARMOR_BEGIN = "-----BEGIN NANSU MESSAGE-----"
ARMOR_END = "-----END NANSU MESSAGE-----"


class DecryptError(Exception):
    """열쇠가 틀렸거나 암호문이 바뀌었습니다."""


@dataclass(frozen=True)
class Argon2Params:
    # RFC 9106의 두 번째 권장값(메모리 64 MiB, 3회)
    time_cost: int = 3
    memory_kib: int = 64 * 1024
    parallelism: int = 4


def _aead(alg: int, key: bytes):
    if alg == ALGS["aes-256-gcm"]:
        return AESGCM(key)
    if alg == ALGS["chacha20-poly1305"]:
        return ChaCha20Poly1305(key)
    raise ValueError(f"모르는 암호 알고리즘 번호: {alg}")


def _alg_id(name: str) -> int:
    try:
        return ALGS[name]
    except KeyError:
        raise ValueError(f"알고리즘은 {', '.join(ALGS)} 중 하나여야 합니다") from None


def derive_key(passphrase: str, salt: bytes, params: Argon2Params) -> bytes:
    if not passphrase:
        raise ValueError("암호문 열쇠가 비어 있습니다")
    return hash_secret_raw(passphrase.encode("utf-8"), salt, time_cost=params.time_cost,
                           memory_cost=params.memory_kib, parallelism=params.parallelism,
                           hash_len=KEY_LEN, type=Type.ID)


# ---------- 암호문 열쇠 모드 ----------

def seal_with_passphrase(data: bytes, passphrase: str, alg: str = "chacha20-poly1305",
                         params: Argon2Params = Argon2Params()) -> bytes:
    alg_id = _alg_id(alg)
    salt = os.urandom(SALT_LEN)
    nonce = os.urandom(NONCE_LEN)
    header = (MAGIC + bytes([VERSION, MODE_PASSPHRASE, alg_id])
              + struct.pack(">BIB", params.time_cost, params.memory_kib, params.parallelism)
              + salt + nonce)
    key = derive_key(passphrase, salt, params)
    return header + _aead(alg_id, key).encrypt(nonce, data, header)


# ---------- 공개키 모드 (X25519 + ML-KEM-768) ----------

X_PRIV, X_PUB = 32, 32
K_SEED, K_PUB, K_CT = 64, 1184, 1088
PRIV_LEN, PUB_LEN = X_PRIV + K_SEED, X_PUB + K_PUB


def generate_keypair() -> tuple[bytes, bytes]:
    """(개인키 96바이트, 공개키 1216바이트)"""
    x = X25519PrivateKey.generate()
    x_raw = x.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                            serialization.NoEncryption())
    k_seed = mlkem.MLKEM768PrivateKey.generate().private_bytes_raw()
    priv = x_raw + k_seed
    return priv, public_from_private(priv)


def public_from_private(priv: bytes) -> bytes:
    if len(priv) != PRIV_LEN:
        raise ValueError("개인키 길이가 맞지 않습니다")
    x_pub = X25519PrivateKey.from_private_bytes(priv[:X_PRIV]).public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    k_pub = mlkem.MLKEM768PrivateKey.from_seed_bytes(priv[X_PRIV:]).public_key().public_bytes_raw()
    return x_pub + k_pub


def _hybrid_key(ss_k: bytes, ss_x: bytes, eph_pub: bytes, k_ct: bytes, recip_pub: bytes) -> bytes:
    transcript = hashes.Hash(hashes.SHA256())
    for part in (eph_pub, k_ct, recip_pub):
        transcript.update(part)
    return HKDF(algorithm=hashes.SHA256(), length=KEY_LEN, salt=transcript.finalize(),
                info=b"nansu hybrid x25519+mlkem768 v1").derive(ss_k + ss_x)


def seal_to_public_key(data: bytes, recipient_pub: bytes, alg: str = "chacha20-poly1305") -> bytes:
    if len(recipient_pub) != PUB_LEN:
        raise ValueError("공개키 길이가 맞지 않습니다")
    alg_id = _alg_id(alg)
    eph = X25519PrivateKey.generate()
    eph_pub = eph.public_key().public_bytes(serialization.Encoding.Raw,
                                            serialization.PublicFormat.Raw)
    ss_x = eph.exchange(X25519PublicKey.from_public_bytes(recipient_pub[:X_PUB]))
    ss_k, k_ct = mlkem.MLKEM768PublicKey.from_public_bytes(recipient_pub[X_PUB:]).encapsulate()
    nonce = os.urandom(NONCE_LEN)
    header = MAGIC + bytes([VERSION, MODE_HYBRID, alg_id]) + eph_pub + k_ct + nonce
    key = _hybrid_key(ss_k, ss_x, eph_pub, k_ct, recipient_pub)
    return header + _aead(alg_id, key).encrypt(nonce, data, header)


# ---------- 풀기 ----------

def describe(blob: bytes) -> str:
    _check_magic(blob)
    mode = "암호문 열쇠(Argon2id)" if blob[6] == MODE_PASSPHRASE else "공개키(X25519+ML-KEM-768)"
    return f"{mode} + {ALG_NAMES.get(blob[7], '?')}"


def _check_magic(blob: bytes) -> None:
    if len(blob) < 8 or blob[:5] != MAGIC:
        raise DecryptError("nansu 암호문이 아닙니다")
    if blob[5] != VERSION:
        raise DecryptError(f"지원하지 않는 형식 판 {blob[5]}")


def open_sealed(blob: bytes, *, passphrase: str | None = None,
                private_key: bytes | None = None) -> bytes:
    _check_magic(blob)
    mode, alg_id = blob[6], blob[7]
    try:
        if mode == MODE_PASSPHRASE:
            if passphrase is None:
                raise DecryptError("이 암호문은 암호문 열쇠가 필요합니다")
            p = 8
            t, m, par = struct.unpack(">BIB", blob[p:p + 6]); p += 6
            # 터무니없는 값으로 기억 공간을 소모시키거나 오류를 내는 것 방지
            if not (1 <= t <= 64 and 1 <= par <= 64 and 8 * par <= m <= 4 * 1024 * 1024):
                raise DecryptError("Argon2 매개변수가 맞지 않습니다 (암호문이 바뀌었을 수 있어요)")
            salt = blob[p:p + SALT_LEN]; p += SALT_LEN
            nonce = blob[p:p + NONCE_LEN]; p += NONCE_LEN
            if len(nonce) != NONCE_LEN:
                raise DecryptError("암호문이 잘렸습니다")
            key = derive_key(passphrase, salt, Argon2Params(t, m, par))
        elif mode == MODE_HYBRID:
            if private_key is None:
                raise DecryptError("이 암호문은 개인키가 필요합니다")
            p = 8
            eph_pub = blob[p:p + X_PUB]; p += X_PUB
            k_ct = blob[p:p + K_CT]; p += K_CT
            nonce = blob[p:p + NONCE_LEN]; p += NONCE_LEN
            if len(nonce) != NONCE_LEN:
                raise DecryptError("암호문이 잘렸습니다")
            recip_pub = public_from_private(private_key)
            ss_x = X25519PrivateKey.from_private_bytes(private_key[:X_PRIV]).exchange(
                X25519PublicKey.from_public_bytes(eph_pub))
            ss_k = mlkem.MLKEM768PrivateKey.from_seed_bytes(private_key[X_PRIV:]).decapsulate(k_ct)
            key = _hybrid_key(ss_k, ss_x, eph_pub, k_ct, recip_pub)
        else:
            raise DecryptError("모르는 모드")
        header, ct = blob[:p], blob[p:]
        return _aead(alg_id, key).decrypt(nonce, ct, header)
    except InvalidTag:
        raise DecryptError("풀 수 없습니다: 열쇠가 틀렸거나 암호문이 바뀌었습니다") from None
    except (struct.error, ValueError, HashingError) as exc:
        raise DecryptError(f"암호문 형식이 깨졌습니다: {exc}") from None


# ---------- 글자 포장 ----------

def armor(blob: bytes) -> str:
    b64 = base64.b64encode(blob).decode("ascii")
    lines = [b64[k:k + 64] for k in range(0, len(b64), 64)]
    return "\n".join([ARMOR_BEGIN, *lines, ARMOR_END]) + "\n"


def dearmor(text: str) -> bytes:
    if ARMOR_BEGIN in text:
        text = text.split(ARMOR_BEGIN, 1)[1].split(ARMOR_END, 1)[0]
    return base64.b64decode("".join(text.split()), validate=True)


def key_to_text(raw: bytes, kind: str) -> str:
    b64 = base64.b64encode(raw).decode("ascii")
    return f"nansu-{kind}-key:\n" + "\n".join(b64[k:k + 64] for k in range(0, len(b64), 64)) + "\n"


def key_from_text(text: str, kind: str) -> bytes:
    prefix = f"nansu-{kind}-key:"
    text = text.strip()
    if not text.startswith(prefix):
        raise ValueError(f"{kind} 열쇠 파일 형식이 아닙니다")
    raw = base64.b64decode("".join(text[len(prefix):].split()), validate=True)
    if len(raw) != {"private": PRIV_LEN, "public": PUB_LEN}[kind]:
        raise ValueError("열쇠 길이가 맞지 않습니다")
    return raw
