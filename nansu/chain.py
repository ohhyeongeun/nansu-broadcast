"""사슬덧셈(chain addition, 지연 피보나치 mod 10) 난수 생성.

씨앗수 d0 d1 ... d(n-1) 에서 출발해 이웃한 두 숫자를 더한 값의 일의 자리를
뒤에 계속 붙입니다: d(k+n) = (d(k) + d(k+1)) mod 10.
냉전기 VIC 암호 같은 손 암호에서 쓰던 방식입니다. 씨앗수 자체는 내보내지 않고,
씨앗 뒤에 새로 생긴 숫자부터 난수로 씁니다.

※ 안전한 난수 생성기가 아닙니다. 씨앗을 짐작하거나 난수 일부가 새면 나머지를
   계산할 수 있습니다. 놀이·교육용으로만 쓰세요.
"""

from __future__ import annotations

import re
from typing import Iterable, Iterator

MIN_SEED_DIGITS = 5


def seed_from_refs(refs: Iterable[str]) -> str:
    """참조 번호 목록(예: 사건번호, 쪽수)에서 숫자만 뽑아 순서대로 이어 붙입니다.

    >>> seed_from_refs(["2019가합1234", "77-12"])
    '201912347712'
    """
    digits = "".join(re.sub(r"\D", "", r) for r in refs)
    return digits


def validate_seed(seed: str) -> str:
    seed = seed.strip()
    if not seed.isdigit() or not seed.isascii():
        raise ValueError("씨앗수는 0~9 숫자로만 적어야 합니다")
    if len(seed) < MIN_SEED_DIGITS:
        raise ValueError(f"씨앗수는 {MIN_SEED_DIGITS}자리 이상이어야 합니다")
    return seed


def chain_digits(seed: str) -> Iterator[int]:
    """씨앗수 뒤로 끝없이 이어지는 사슬덧셈 숫자열."""
    buf = [int(c) for c in validate_seed(seed)]
    i = 0
    while True:
        d = (buf[i] + buf[i + 1]) % 10
        buf.append(d)
        yield d
        i += 1
        if i > 4096:  # 기억 공간을 일정하게 유지
            buf = buf[i:]
            i = 0


def keystream(seed: str, length: int) -> str:
    out = []
    gen = chain_digits(seed)
    for _ in range(length):
        out.append(str(next(gen)))
    return "".join(out)
