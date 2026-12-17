"""방송 형식: 5자리 묶음, 머리말(호출부호·묶음 수·지표군), 검사숫자, 방송문, 해독표,
가짜 방송(더미 트래픽), 그리고 바이트 <-> 숫자 바꾸기."""

from __future__ import annotations

import re
import secrets
from dataclasses import dataclass

GROUP = 5
REPEAT_MARK = "다시 한번 반복하겠습니다."


@dataclass
class Message:
    body: str                       # 5의 배수 길이 숫자열
    call_sign: str | None = None    # 받는 쪽 호출부호 (숫자)
    indicator: str | None = None    # 지표군 (일회용 난수표 장 번호)

    @property
    def groups(self) -> list[str]:
        return to_groups(self.body)

    @property
    def check(self) -> str:
        return check_group(self.body)


def to_groups(digits: str) -> list[str]:
    if len(digits) % GROUP:
        raise ValueError("숫자열 길이가 5의 배수가 아닙니다")
    return [digits[k:k + GROUP] for k in range(0, len(digits), GROUP)]


def check_group(digits: str) -> str:
    """검사숫자: 묶음들을 세로로 자리마다 더한 일의 자리 (손으로 계산 가능).

    받아 적다가 숫자 하나를 틀리면 걸립니다. 일부러 고친 것은 막지 못합니다.
    """
    sums = [0] * GROUP
    for g in to_groups(digits):
        for k, c in enumerate(g):
            sums[k] += int(c)
    return "".join(str(s % 10) for s in sums)


def read_group(g: str) -> str:
    """'45935' -> '459페지 35번'"""
    return f"{g[:3]}페지 {g[3:]}번"


def render(msg: Message, style: str = "script", recipient: str = "15호 탐사대원",
           subject: str = "물리", repeat: int = 2) -> str:
    """style: 'script'(페지·번 방송문) 또는 'groups'(5자리 묶음 전문)."""
    head = []
    if msg.call_sign:
        head.append(f"호출부호 {msg.call_sign}.")
    head.append(f"{len(msg.groups)}묶음.")
    block = [" ".join(head)]
    if msg.indicator:
        block.append(f"지표군 {msg.indicator}.")
    if style == "script":
        block.append(", ".join(read_group(g) for g in msg.groups) + ".")
    elif style == "groups":
        gs = msg.groups
        block += [" ".join(gs[k:k + 10]) for k in range(0, len(gs), 10)]
    else:
        raise ValueError("style은 script 또는 groups")
    block.append(f"검사 {msg.check}.")

    if style == "groups":
        return "\n".join(block) + "\n"
    lines = [f"지금부터 {recipient}들을 위한 원격교육대학 {subject} 복습과제를 알려드리겠습니다.", ""]
    lines += block
    for _ in range(max(0, repeat - 1)):
        lines += ["", REPEAT_MARK, ""] + block
    lines += ["", f"이상으로 {recipient}들을 위한 원격교육대학 {subject} 복습과제를 마치겠습니다."]
    return "\n".join(lines) + "\n"


_PAGE_RE = re.compile(r"(\d{3})\s*페지\s*(\d{2})\s*번")
_CALL_RE = re.compile(r"호출부호\s*(\d+)\s*\.?")
_COUNT_RE = re.compile(r"(\d+)\s*묶음\s*\.?")
_IND_RE = re.compile(r"지표군\s*(\d{5})\s*\.?")
_CHECK_RE = re.compile(r"검사\s*(\d{5})\s*\.?")


def parse(text: str, verify: bool = True) -> Message:
    """방송문이나 묶음 전문을 읽습니다. 반복 부분은 읽지 않고, 묶음 수와 검사숫자를 확인합니다."""
    first = text.split(REPEAT_MARK, 1)[0]

    def take(rx):
        nonlocal first
        m = rx.search(first)
        if not m:
            return None
        first = first[:m.start()] + " " + first[m.end():]
        return m.group(1)

    call, count, ind, chk = take(_CALL_RE), take(_COUNT_RE), take(_IND_RE), take(_CHECK_RE)
    pairs = _PAGE_RE.findall(first)
    groups = [p + n for p, n in pairs] if pairs else re.findall(r"(?<!\d)\d{5}(?!\d)", first)
    if not groups:
        raise ValueError("숫자 묶음을 찾지 못했습니다")
    msg = Message(body="".join(groups), call_sign=call, indicator=ind)
    if verify:
        if count is not None and int(count) != len(groups):
            raise ValueError(f"묶음 수가 맞지 않습니다: 머리말은 {count}, 받은 것은 {len(groups)}")
        if chk is not None and chk != msg.check:
            raise ValueError(f"검사숫자가 맞지 않습니다 ({chk} ≠ {msg.check}). 받아 적다가 틀렸을 수 있어요")
    return msg


def dummy(groups: int = 20, call_sign: str | None = None, with_indicator: bool = True) -> Message:
    """가짜 방송: 진짜와 같은 형식의 완전 무작위 숫자. 보낼 것이 없는 날에도 같은 모양으로
    내보내면, 방송 횟수나 길이만 보고 진짜 내용이 있는 날을 짐작하기 어려워집니다."""
    if groups < 1:
        raise ValueError("묶음 수는 1 이상")
    r = lambda n: "".join(str(secrets.randbelow(10)) for _ in range(n))
    return Message(body=r(groups * GROUP), call_sign=call_sign or r(3),
                   indicator=r(GROUP) if with_indicator else None)


# ---------- 바이트 <-> 숫자 (현대 암호문을 방송으로 내보낼 때) ----------

def bytes_to_digits(data: bytes) -> str:
    """바이트 하나를 세 자리(000~255)로 적고 9로 5자리 묶음을 채웁니다."""
    digits = "".join(f"{b:03d}" for b in data)
    return digits + "9" * ((-len(digits)) % GROUP)


def digits_to_bytes(digits: str) -> bytes:
    out = bytearray()
    for k in range(0, len(digits) - 2, 3):
        v = int(digits[k:k + 3])
        if v > 255:  # 채움 숫자 '999'에 닿음
            break
        out.append(v)
    return bytes(out)


# ---------- 해독표 ----------

def decode_sheet(encoder_lines: list[str], *, seed: str | None = None,
                 refs: list[str] | None = None, pad_digits: str | None = None,
                 indicator: str | None = None, phrases: dict[str, str] | None = None) -> str:
    lines = ["[해독표] 받는 사람만 가질 것", ""]
    if indicator:
        lines.append(f"■ 지표군 {indicator}: 이 장의 난수표를 쓸 것")
    lines += [
        "■ 1단계: 방송의 묶음 수와 검사숫자로 받아 적은 숫자를 확인한다. 반복 부분은 버린다.",
        "■ 2단계: 아래 난수를 자리마다 뺀다 (받아내림 없음, 음수면 +10)",
        "■ 3단계: 아래 부호화 규칙으로 숫자를 글자로 바꾼다. 자음으로 시작하면 초성·중성·종성 세 기호가 한 글자",
        "■ 끝에 남는 (띄움)과 자투리 숫자는 버린다",
        "",
    ]
    if seed is not None:
        if refs:
            lines.append("■ 난수 만들기: 아래 참조 번호들에서 숫자만 뽑아 순서대로 이어 붙인 것이 씨앗수")
            lines += [f"    {r}" for r in refs]
        lines += [
            f"■ 씨앗수: {seed}",
            "■ 사슬덧셈: 이웃한 두 숫자를 더해 일의 자리만 뒤에 붙인다. 씨앗 뒤에 새로 생긴 숫자부터 쓴다.",
        ]
    if pad_digits is not None:
        lines.append("■ 일회용 난수표 (한 번 쓰면 버릴 것. 두 번 쓰면 암호가 무너짐)")
        groups = to_groups(pad_digits)
        for k in range(0, len(groups), 6):
            lines.append("    " + " ".join(groups[k:k + 6]))
    lines += [""] + encoder_lines
    if phrases:
        lines += ["", "■ 암호책"]
        items = sorted(phrases.items())
        for k in range(0, len(items), 4):
            lines.append("    " + "   ".join(f"{c} {t}" for c, t in items[k:k + 4]))
    return "\n".join(lines) + "\n"
