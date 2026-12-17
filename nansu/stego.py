"""이미지 숨기기 층: 무손실 PNG의 최하위 비트(LSB)에 바이트를 숨깁니다.

- 빨강·초록·파랑 값마다 맨 끝 비트 하나만 바꿉니다 (알파 채널은 건드리지 않음).
  사람 눈으로는 차이를 알아보기 어렵지만, 통계 분석(스테그분석)에는 걸릴 수 있습니다.
- 숨기기는 '숨기는 것'이지 '잠그는 것'이 아닙니다. 그래서 기본값으로는 nansu 암호문만
  받습니다. 먼저 modern 층으로 암호화하세요.
- 결과는 꼭 PNG로 저장합니다. JPEG로 다시 저장하거나, 메신저·SNS가 사진을 줄이거나
  압축하면 숨긴 비트가 사라집니다. 파일 그대로 주고받아야 합니다.
- 흩뿌리기 열쇠(scatter key)를 주면 비트를 그림 전체에 흩어 놓아 앞쪽부터 차례로 채운
  흔적을 줄입니다. 이것은 보호 장치가 아니라 눈속임일 뿐이고, 보호는 암호화가 합니다.
"""

from __future__ import annotations

import hashlib
import os
import struct

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms
from PIL import Image

from .modern import MAGIC as SEALED_MAGIC

FRAME_MAGIC = b"NSG1"
FRAME_HEADER = len(FRAME_MAGIC) + 4


class CapacityError(ValueError):
    pass


def _load(path: str) -> Image.Image:
    img = Image.open(path)
    img.load()
    if img.mode not in ("RGB", "RGBA"):
        has_alpha = "A" in img.getbands() or "transparency" in img.info
        img = img.convert("RGBA" if has_alpha else "RGB")
    return img


def _channel_slots(img: Image.Image) -> int:
    return img.width * img.height * 3


def capacity(path_or_img) -> int:
    """숨길 수 있는 최대 바이트 수."""
    img = _load(path_or_img) if isinstance(path_or_img, str) else path_or_img
    return max(0, _channel_slots(img) // 8 - FRAME_HEADER)


def _slot_to_index(slot: int, bpp: int) -> int:
    """slot번째 RGB 값이 tobytes() 바이트열에서 몇 번째인지."""
    pixel, ch = divmod(slot, 3)
    return pixel * bpp + ch


class _Positions:
    """비트를 둘 자리 순서. 열쇠가 없으면 앞에서부터, 있으면 겹치지 않게 흩뿌림."""

    def __init__(self, total: int, scatter_key: str | None):
        self.total = total
        self.next_seq = 0
        self.used: set[int] = set()
        self.buf = b""
        self.stream = None
        if scatter_key:
            seed = hashlib.sha256(b"nansu-stego-scatter-v1" + scatter_key.encode("utf-8")).digest()
            self.stream = Cipher(algorithms.ChaCha20(seed, bytes(16)), mode=None).encryptor()

    def take(self, n: int) -> list[int]:
        if self.stream is None:
            start = self.next_seq
            self.next_seq += n
            return list(range(start, start + n))
        if len(self.used) + n > self.total:
            raise CapacityError("자리가 모자랍니다")
        out = []
        while len(out) < n:
            if len(self.buf) < 8:
                self.buf += self.stream.update(bytes(8192))
            (r,), self.buf = struct.unpack(">Q", self.buf[:8]), self.buf[8:]
            s = r % self.total
            if s not in self.used:
                self.used.add(s)
                out.append(s)
        return out


def embed(cover_path: str, payload: bytes, out_path: str, *, scatter_key: str | None = None,
          allow_plain: bool = False) -> int:
    """payload를 cover 그림에 숨겨 out_path(PNG)로 저장합니다. 쓴 비트 수를 돌려줍니다."""
    if not out_path.lower().endswith(".png"):
        raise ValueError("결과 그림은 .png로 저장해야 합니다 (JPEG 등은 숨긴 비트를 지웁니다)")
    if not allow_plain and not payload.startswith(SEALED_MAGIC):
        raise ValueError("암호화하지 않은 내용입니다. 먼저 암호화하거나 allow_plain=True를 주세요")
    img = _load(cover_path)
    cap = capacity(img)
    if len(payload) > cap:
        raise CapacityError(f"그림이 작습니다: {len(payload)}바이트를 숨기려면 더 큰 그림이 필요합니다 "
                            f"(이 그림은 최대 {cap}바이트)")
    frame = FRAME_MAGIC + struct.pack(">I", len(payload)) + payload
    bits = [(byte >> (7 - k)) & 1 for byte in frame for k in range(8)]
    bpp = len(img.getbands())
    raw = bytearray(img.tobytes())
    pos = _Positions(_channel_slots(img), scatter_key)
    for slot, bit in zip(pos.take(len(bits)), bits):
        i = _slot_to_index(slot, bpp)
        raw[i] = (raw[i] & 0xFE) | bit
    out = Image.frombytes(img.mode, img.size, bytes(raw))
    tmp = out_path + ".tmp-" + os.urandom(4).hex() + ".png"
    out.save(tmp, format="PNG", optimize=True)
    os.replace(tmp, out_path)
    return len(bits)


def extract(stego_path: str, *, scatter_key: str | None = None) -> bytes:
    img = _load(stego_path)
    bpp = len(img.getbands())
    raw = img.tobytes()
    total = _channel_slots(img)
    pos = _Positions(total, scatter_key)

    def read_bytes(n: int) -> bytes:
        if n * 8 > total:
            raise ValueError("숨긴 내용을 찾지 못했습니다")
        out = bytearray()
        slots = pos.take(n * 8)
        for b in range(n):
            v = 0
            for k in range(8):
                v = (v << 1) | (raw[_slot_to_index(slots[b * 8 + k], bpp)] & 1)
            out.append(v)
        return bytes(out)

    try:
        head = read_bytes(FRAME_HEADER)
    except CapacityError:
        raise ValueError("숨긴 내용을 찾지 못했습니다") from None
    if head[:4] != FRAME_MAGIC:
        raise ValueError("숨긴 내용을 찾지 못했습니다 (흩뿌리기 열쇠가 다르거나, 그림이 다시 압축되었을 수 있어요)")
    (length,) = struct.unpack(">I", head[4:])
    if length > total // 8 - FRAME_HEADER:
        raise ValueError("숨긴 내용의 길이가 그림보다 큽니다. 그림이 손상되었습니다")
    return read_bytes(length)
