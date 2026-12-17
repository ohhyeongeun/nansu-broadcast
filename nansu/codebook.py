"""두 자리 숫자 부호표 (자모 부호표).

한글은 한 음절을 초성·중성·종성 세 부호(6자리)로, 그 밖의 기호는 부호 하나(2자리)로
적습니다. 00~99 가운데 어느 번호를 어느 자모에 줄지는 '부호표 열쇠'로 섞어 정합니다.
같은 열쇠를 쓰면 언제나 같은 부호표가 나옵니다.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Sequence, TypeVar

from .chain import chain_digits
from .hangul import FINALS, INITIALS, MEDIALS

NO_FINAL = "(없음)"
SPACE = "(띄움)"
PHRASE = "(암호책)"   # 뒤의 숫자 4자리가 암호책 번호
FIGURE = "(숫자)"     # 체커보드에서 숫자 구간을 열고 닫는 표시

CONSONANTS = sorted(set(INITIALS) | set(f for f in FINALS if f), key=ord)
VOWELS = list(MEDIALS)
PUNCT = list(".,?!-")
DIGITS = list("0123456789")

# 자모 부호표에 들어가는 기호 69개
SYMBOLS: list[str] = CONSONANTS + VOWELS + [SPACE, NO_FINAL, PHRASE] + DIGITS + PUNCT

DEFAULT_CODEBOOK_KEY = "3141592653"

T = TypeVar("T")


def keyed_shuffle(items: Sequence[T], key: str) -> list[T]:
    """열쇠 숫자로 목록을 섞습니다 (사슬덧셈 숫자 두 개씩으로 Fisher-Yates).

    같은 열쇠면 언제나 같은 결과가 나옵니다. 암호학적으로 안전한 섞기는 아닙니다.
    """
    out = list(items)
    if len(out) > 100:
        raise ValueError("100개 이하만 섞을 수 있습니다")
    gen = chain_digits(key)
    for i in range(len(out) - 1, 0, -1):
        bound = i + 1
        limit = 100 - (100 % bound)
        while True:
            r = next(gen) * 10 + next(gen)
            if r < limit:
                break
        j = r % bound
        out[i], out[j] = out[j], out[i]
    return out


@dataclass(frozen=True)
class Codebook:
    key: str
    to_code: dict = field(repr=False)
    to_symbol: dict = field(repr=False)

    def table(self) -> list[tuple[str, str]]:
        """(부호, 기호) 목록, 부호 순."""
        return sorted(((c, s) for s, c in self.to_code.items()), key=lambda x: x[0])


def make_codebook(key: str = DEFAULT_CODEBOOK_KEY) -> Codebook:
    codes = keyed_shuffle([f"{n:02d}" for n in range(100)], key)
    to_code = {s: codes[i] for i, s in enumerate(SYMBOLS)}
    return Codebook(key=key, to_code=to_code, to_symbol={c: s for s, c in to_code.items()})
