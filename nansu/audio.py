"""소리 송출 층: 16톤 MFSK 신호를 WAV 파일로 만들고, 리드-솔로몬 오류 정정을 붙입니다.

- 바이트를 4비트씩 나눠 16개 음 가운데 하나로 냅니다 (1000 Hz부터 31.25 Hz 간격,
  한 음 32 ms, 8 kHz 표본). 단파 디지털 방송에서 쓰는 MFSK와 같은 생각입니다.
- 받는 쪽이 다시 보내 달라고 할 수 없는 일방향 방송이라, 리드-솔로몬(reedsolo) 부호로
  255바이트 덩어리마다 고칠 수 있는 여유 바이트를 붙입니다 (기본 32바이트 → 덩어리당
  16바이트까지 틀려도 복구).
- 이 파일을 실제 무선으로 내보내는 것은 이 프로그램이 하지 않습니다. 전파를 쏘려면
  나라마다 허가가 필요합니다. 그냥 소리 파일로 주고받으며 노는 용도입니다.
- 오류 정정은 '잡음'을 고칠 뿐 '위조'를 막지 않습니다. 위조는 현대 암호 층의 인증 태그가 잡습니다.
"""

from __future__ import annotations

import math
import struct
import wave

from reedsolo import ReedSolomonError, RSCodec

RATE = 8000
SYMBOL_SAMPLES = 256          # 32 ms
BASE_HZ = 1000.0
SPACING_HZ = RATE / SYMBOL_SAMPLES   # 31.25 Hz: 음끼리 서로 간섭하지 않는 간격
TONES = 16
AMPLITUDE = 0.5
PREAMBLE = [0, 15] * 4        # 시작을 알리는 음 (귀로도 들림)
MAGIC = b"NSA1"
DEFAULT_ECC = 32


def _tone(k: int) -> float:
    return BASE_HZ + k * SPACING_HZ


def _symbols(data: bytes) -> list[int]:
    out = []
    for b in data:
        out += [b >> 4, b & 0x0F]
    return out


def encode_wav(payload: bytes, path: str, ecc: int = DEFAULT_ECC) -> float:
    """payload를 WAV로 만듭니다. 길이(초)를 돌려줍니다.

    첫 머리(머리말 9바이트)는 오류 정정 여유를 따로 크게 줘서, 길이 정보가 깨지지 않게 합니다.
    """
    head = MAGIC + bytes([ecc]) + struct.pack(">I", len(payload))
    head_coded = bytes(RSCodec(32).encode(head))             # 41바이트, 16바이트까지 복구
    body_coded = bytes(RSCodec(ecc).encode(payload)) if payload else b""
    syms = PREAMBLE + _symbols(head_coded + body_coded)
    frames = bytearray()
    phase = 0.0
    for s in syms:
        step = 2 * math.pi * _tone(s) / RATE
        for n in range(SYMBOL_SAMPLES):
            # 음 사이가 매끄럽게 이어지도록 위상을 이어 감
            frames += struct.pack("<h", int(AMPLITUDE * 32767 * math.sin(phase)))
            phase += step
        phase %= 2 * math.pi
    with wave.open(path, "wb") as w:
        w.setnchannels(1)
        w.setsampwidth(2)
        w.setframerate(RATE)
        w.writeframes(bytes(frames))
    return len(syms) * SYMBOL_SAMPLES / RATE


def _goertzel_coeffs() -> list[float]:
    return [2 * math.cos(2 * math.pi * _tone(k) / RATE) for k in range(TONES)]


def _detect(samples: list[float], start: int, coeffs: list[float]) -> int:
    best, best_p = 0, -1.0
    seg = samples[start:start + SYMBOL_SAMPLES]
    for k, c in enumerate(coeffs):
        s1 = s2 = 0.0
        for x in seg:
            s0 = x + c * s1 - s2
            s2, s1 = s1, s0
        p = s1 * s1 + s2 * s2 - c * s1 * s2
        if p > best_p:
            best, best_p = k, p
    return best


def read_samples(path: str) -> list[float]:
    with wave.open(path, "rb") as w:
        if w.getframerate() != RATE or w.getsampwidth() != 2:
            raise ValueError("이 프로그램이 만든 8 kHz 16비트 WAV만 읽을 수 있습니다")
        ch = w.getnchannels()
        raw = w.readframes(w.getnframes())
    vals = struct.unpack("<%dh" % (len(raw) // 2), raw)
    return [v / 32768 for v in vals[::ch]]


def decode_samples(samples: list[float]) -> bytes:
    coeffs = _goertzel_coeffs()
    pos = len(PREAMBLE) * SYMBOL_SAMPLES

    def read_bytes(n: int) -> bytes:
        nonlocal pos
        out = bytearray()
        for _ in range(n):
            if pos + 2 * SYMBOL_SAMPLES > len(samples):
                raise ValueError("소리가 중간에 끊겼습니다")
            hi = _detect(samples, pos, coeffs); pos += SYMBOL_SAMPLES
            lo = _detect(samples, pos, coeffs); pos += SYMBOL_SAMPLES
            out.append(hi << 4 | lo)
        return bytes(out)

    try:
        head = bytes(RSCodec(32).decode(read_bytes(9 + 32))[0])
    except ReedSolomonError:
        raise ValueError("머리말을 복구하지 못했습니다 (잡음이 너무 많거나 다른 파일)") from None
    if head[:4] != MAGIC:
        raise ValueError("nansu 소리 파일이 아닙니다")
    ecc = head[4]
    (length,) = struct.unpack(">I", head[5:9])
    if length == 0:
        return b""
    chunks = math.ceil(length / (255 - ecc))
    coded_len = length + chunks * ecc
    if pos + coded_len * 2 * SYMBOL_SAMPLES > len(samples):
        raise ValueError("소리가 머리말에 적힌 길이보다 짧습니다")
    try:
        return bytes(RSCodec(ecc).decode(read_bytes(coded_len))[0])
    except ReedSolomonError:
        raise ValueError("오류가 너무 많아 복구하지 못했습니다") from None


def decode_wav(path: str) -> bytes:
    return decode_samples(read_samples(path))
