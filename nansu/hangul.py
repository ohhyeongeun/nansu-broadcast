"""한글 완성형 음절을 초성·중성·종성 자모로 나누고 다시 합칩니다."""

from __future__ import annotations

SBASE = 0xAC00
SCOUNT = 11172
NCOUNT = 21 * 28

# 호환 자모로 적은 순서표 (유니코드 결합 순서와 같음)
INITIALS = "ㄱㄲㄴㄷㄸㄹㅁㅂㅃㅅㅆㅇㅈㅉㅊㅋㅌㅍㅎ"
MEDIALS = "ㅏㅐㅑㅒㅓㅔㅕㅖㅗㅘㅙㅚㅛㅜㅝㅞㅟㅠㅡㅢㅣ"
FINALS = ("", "ㄱ", "ㄲ", "ㄳ", "ㄴ", "ㄵ", "ㄶ", "ㄷ", "ㄹ", "ㄺ", "ㄻ", "ㄼ", "ㄽ",
          "ㄾ", "ㄿ", "ㅀ", "ㅁ", "ㅂ", "ㅄ", "ㅅ", "ㅆ", "ㅇ", "ㅈ", "ㅊ", "ㅋ", "ㅌ",
          "ㅍ", "ㅎ")


def is_syllable(ch: str) -> bool:
    return len(ch) == 1 and SBASE <= ord(ch) < SBASE + SCOUNT


def decompose(ch: str) -> tuple[str, str, str]:
    """'강' -> ('ㄱ', 'ㅏ', 'ㅇ'). 받침이 없으면 종성은 ''."""
    if not is_syllable(ch):
        raise ValueError(f"한글 음절이 아닙니다: {ch!r}")
    idx = ord(ch) - SBASE
    return INITIALS[idx // NCOUNT], MEDIALS[(idx % NCOUNT) // 28], FINALS[idx % 28]


def compose(initial: str, medial: str, final: str = "") -> str:
    try:
        i = INITIALS.index(initial)
        m = MEDIALS.index(medial)
        f = FINALS.index(final)
    except ValueError as exc:
        raise ValueError(f"합칠 수 없는 자모: {initial!r} {medial!r} {final!r}") from exc
    if len(initial) != 1 or len(medial) != 1:
        raise ValueError(f"합칠 수 없는 자모: {initial!r} {medial!r}")
    return chr(SBASE + i * NCOUNT + m * 28 + f)
