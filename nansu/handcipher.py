"""손 암호 층: 숫자 부호화 + 난수 더하기(받아올림 없음, mod 10).

1. 글을 숫자열로 부호화합니다 (encoding: 자모 부호표 또는 스트래들링 체커보드, 암호책 선택).
2. 같은 길이의 난수를 자리마다 더하고 일의 자리만 남깁니다.
3. 5자리 묶음에 맞게 끝을 채웁니다.

난수는 둘 중 하나에서 얻습니다.
- 일회용 난수표(OTP): 운영체제 보안 난수(secrets)로 만든 숫자열. 정말 무작위이고,
  평문만큼 길고, 비밀이며, 딱 한 번만 쓰면 이론상 풀 수 없습니다.
  같은 난수표를 두 번 쓰면 두 암호문을 빼서 난수를 지울 수 있어 무너집니다.
  또 OTP는 내용을 감출 뿐, 중간에 숫자를 바꿔치기하는 것은 막지 못합니다.
- 사슬덧셈(seed/refs): 짧은 씨앗수에서 늘린 숫자열. 편하지만 안전하지 않습니다.
"""

from __future__ import annotations

import secrets
from dataclasses import dataclass

from . import chain
from .encoding import _Encoder, make_encoder
from .phrases import PhraseBook

GROUP = 5


def add_mod10(a: str, b: str) -> str:
    if len(b) < len(a):
        raise ValueError("난수가 평문보다 짧습니다")
    return "".join(str((int(x) + int(y)) % 10) for x, y in zip(a, b))


def sub_mod10(a: str, b: str) -> str:
    if len(b) < len(a):
        raise ValueError("난수가 암호문보다 짧습니다")
    return "".join(str((int(x) - int(y)) % 10) for x, y in zip(a, b))


def random_digits(n: int) -> str:
    return "".join(str(secrets.randbelow(10)) for _ in range(n))


@dataclass
class OneTimePad:
    indicator: str  # 방송에서 '지표군'으로 내보내는 번호 (어느 난수표 장인지)
    digits: str


def new_pad(length: int) -> OneTimePad:
    """일회용 난수표를 만듭니다. 길이는 5의 배수로 올림."""
    length += (-length) % GROUP
    return OneTimePad(indicator=random_digits(GROUP), digits=random_digits(length))


def _plain(text: str, enc: _Encoder, phrases: PhraseBook | None) -> str:
    return enc.pad(enc.encode(text, phrases), GROUP)


def encrypt_with_seed(text: str, seed: str, enc: _Encoder | None = None,
                      phrases: PhraseBook | None = None) -> str:
    enc = enc or make_encoder()
    plain = _plain(text, enc, phrases)
    return add_mod10(plain, chain.keystream(seed, len(plain)))


def decrypt_with_seed(cipher: str, seed: str, enc: _Encoder | None = None,
                      phrases: PhraseBook | None = None) -> str:
    enc = enc or make_encoder()
    return enc.decode(sub_mod10(cipher, chain.keystream(seed, len(cipher))), phrases)


def encrypt_with_pad(text: str, enc: _Encoder | None = None, phrases: PhraseBook | None = None,
                     pad: OneTimePad | None = None) -> tuple[str, OneTimePad]:
    enc = enc or make_encoder()
    plain = _plain(text, enc, phrases)
    pad = pad or new_pad(len(plain))
    return add_mod10(plain, pad.digits), pad


def decrypt_with_pad(cipher: str, pad_digits: str, enc: _Encoder | None = None,
                     phrases: PhraseBook | None = None) -> str:
    enc = enc or make_encoder()
    return enc.decode(sub_mod10(cipher, pad_digits), phrases)
