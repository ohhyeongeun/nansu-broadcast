"""글자 → 숫자 부호화 (암호화 전 단계).

두 가지 부호화를 고를 수 있습니다.

- JamoEncoder (자모 부호표): 모든 기호가 두 자리. 단순하고 손으로 풀기 쉽습니다.
- Checkerboard (스트래들링 체커보드): VIC 암호에서 쓰던 방식을 한글 자모에 맞춘 것.
  가장 흔한 기호 4개(띄움, 받침 없음, ㅇ, ㅏ)는 한 자리, 나머지는 두 자리로 적어
  숫자열이 짧아집니다. 어느 숫자가 한 자리 기호이고 어느 숫자가 줄 머리인지,
  나머지 기호가 어디에 놓이는지는 열쇠로 섞습니다.

두 방식 모두 암호책(phrases.PhraseBook)을 함께 쓸 수 있습니다: '(암호책)' 기호 뒤에
문구 번호 4자리를 그대로 적습니다.
"""

from __future__ import annotations

from .codebook import (CONSONANTS, DEFAULT_CODEBOOK_KEY, DIGITS, FIGURE, NO_FINAL, PHRASE,
                       PUNCT, SPACE, VOWELS, Codebook, keyed_shuffle, make_codebook)
from .hangul import INITIALS, MEDIALS, FINALS, compose, decompose, is_syllable
from .phrases import PhraseBook

_END = object()


class _Encoder:
    name = ""

    # --- 하위 클래스가 채움 ---
    def code(self, sym: str) -> str: raise NotImplementedError
    def number(self, digits: str) -> str: raise NotImplementedError
    def reader(self, digits: str) -> "_Reader": raise NotImplementedError
    def pad_unit(self) -> str: return self.code(SPACE)
    def describe(self) -> list[str]: raise NotImplementedError

    # --- 공통 ---
    def encode(self, text: str, phrases: PhraseBook | None = None) -> str:
        tokens = phrases.tokenize(text) if phrases else [("char", c) for c in text]
        out: list[str] = []
        last_space = False
        k = 0
        while k < len(tokens):
            kind, val = tokens[k]
            if kind == "phrase":
                out.append(self.code(PHRASE) + val)
                last_space = False
                k += 1
                continue
            ch = val
            if ch in DIGITS:
                run = ""
                while k < len(tokens) and tokens[k][0] == "char" and tokens[k][1] in DIGITS:
                    run += tokens[k][1]
                    k += 1
                out.append(self.number(run))
                last_space = False
                continue
            if is_syllable(ch):
                i, m, f = decompose(ch)
                out += [self.code(i), self.code(m), self.code(f or NO_FINAL)]
                last_space = False
            elif ch.isspace():
                if out and not last_space:
                    out.append(self.code(SPACE))
                last_space = True
            elif ch in PUNCT:
                out.append(self.code(ch))
                last_space = False
            else:
                raise ValueError(f"부호화할 수 없는 글자입니다: {ch!r} "
                                 "(한글 음절, 숫자, 띄어쓰기, . , ? ! - 만 쓸 수 있어요)")
            k += 1
        return "".join(out)

    def decode(self, digits: str, phrases: PhraseBook | None = None) -> str:
        r = self.reader(digits)
        out: list[str] = []
        while True:
            start = r.pos
            sym = r.next()
            if sym is _END:
                break
            if sym in INITIALS:
                med, fin = r.next(), r.next()
                if med is _END or fin is _END:
                    break  # 끝자투리
                if med not in MEDIALS or not (fin == NO_FINAL or fin in FINALS):
                    raise ValueError(f"{start + 1}번째 자리에서 음절을 맞출 수 없습니다")
                out.append(compose(sym, med, "" if fin == NO_FINAL else fin))
            elif sym == SPACE:
                out.append(" ")
            elif sym == PHRASE:
                code = r.raw(4)
                if code is None:
                    break
                if phrases is None:
                    raise ValueError("암호책 번호가 들어 있습니다. 같은 암호책을 주세요")
                out.append(phrases.lookup(code))
            elif sym == FIGURE:
                out.append(r.figures())
            elif sym in DIGITS or sym in PUNCT:
                out.append(sym)
            else:
                raise ValueError(f"{start + 1}번째 자리의 기호 {sym}로는 글자가 시작될 수 없습니다")
        return "".join(out).rstrip()

    def pad(self, digits: str, group: int = 5) -> str:
        """묶음 길이에 맞게 끝을 띄움으로 채웁니다 (해독할 때 버려짐)."""
        import secrets
        need = (-len(digits)) % group
        unit = self.pad_unit()
        filler = ""
        while need - len(filler) >= len(unit):
            filler += unit
        while len(filler) < need:
            filler += str(secrets.randbelow(10))  # 홀수 자투리 (해독 때 버려짐)
        return digits + filler


class _Reader:
    def __init__(self, digits: str):
        self.d = digits
        self.pos = 0

    def raw(self, n: int) -> str | None:
        if self.pos + n > len(self.d):
            self.pos = len(self.d)
            return None
        s = self.d[self.pos:self.pos + n]
        self.pos += n
        return s

    def next(self):
        raise NotImplementedError

    def figures(self) -> str:
        raise ValueError("이 부호화에는 숫자 구간 표시가 없습니다")


# ---------------- 자모 부호표 ----------------

class JamoEncoder(_Encoder):
    name = "jamo"

    def __init__(self, book: Codebook | None = None):
        self.book = book or make_codebook()

    def code(self, sym: str) -> str:
        return self.book.to_code[sym]

    def number(self, digits: str) -> str:
        return "".join(self.book.to_code[c] for c in digits)

    def reader(self, digits: str) -> _Reader:
        book = self.book

        class R(_Reader):
            def next(self):
                two = self.raw(2)
                if two is None:
                    return _END
                sym = book.to_symbol.get(two)
                if sym is None:
                    raise ValueError(f"{self.pos - 1}번째 자리의 부호 {two}는 부호표에 없습니다")
                return sym
        return R(digits)

    def describe(self) -> list[str]:
        lines = [f"■ 부호화: 자모 부호표 (부호표 열쇠 {self.book.key}), 모든 기호 2자리",
                 "  한 글자 = 초성·중성·종성 세 부호. (암호책) 뒤 4자리는 암호책 번호."]
        table = self.book.table()
        for k in range(0, len(table), 6):
            lines.append("    " + "   ".join(f"{c} {s}" for c, s in table[k:k + 6]))
        return lines


# ---------------- 스트래들링 체커보드 ----------------

SINGLES = [SPACE, NO_FINAL, "ㅇ", "ㅏ"]
CB_SYMBOLS = CONSONANTS + VOWELS + [SPACE, NO_FINAL, PHRASE, FIGURE] + PUNCT


class Checkerboard(_Encoder):
    """한글 자모용 스트래들링 체커보드.

    숫자 10개 중 4개는 한 자리 기호, 6개는 줄 머리(두 자리 부호의 첫 숫자)입니다.
    숫자는 (숫자) 표시로 열고, 각 숫자를 두 번 겹쳐 적고(3 → 33), (숫자)로 닫습니다.
    """
    name = "checkerboard"

    def __init__(self, key: str = DEFAULT_CODEBOOK_KEY):
        self.key = key
        cols = keyed_shuffle(list("0123456789"), key)
        self.single_digits = cols[:4]
        self.row_digits = cols[4:]
        rest = keyed_shuffle([s for s in CB_SYMBOLS if s not in SINGLES], key[::-1] + "7")
        self.to_code: dict[str, str] = {s: d for s, d in zip(SINGLES, self.single_digits)}
        two_digit = [r + c for r in self.row_digits for c in "0123456789"]
        for sym, code in zip(rest, two_digit):
            self.to_code[sym] = code
        fig = self.to_code[FIGURE]
        if fig[0] == fig[1]:  # 겹친 숫자와 헷갈리지 않게 바꿔 둠
            for sym in rest:
                c = self.to_code[sym]
                if c[0] != c[1]:
                    self.to_code[FIGURE], self.to_code[sym] = c, fig
                    break
        self.to_symbol = {c: s for s, c in self.to_code.items()}

    def code(self, sym: str) -> str:
        return self.to_code[sym]

    def number(self, digits: str) -> str:
        f = self.to_code[FIGURE]
        return f + "".join(c * 2 for c in digits) + f

    def reader(self, digits: str) -> _Reader:
        cb = self

        class R(_Reader):
            def next(self):
                d = self.raw(1)
                if d is None:
                    return _END
                if d in cb.single_digits:
                    return cb.to_symbol[d]
                e = self.raw(1)
                if e is None:
                    return _END
                sym = cb.to_symbol.get(d + e)
                if sym is None:
                    raise ValueError(f"{self.pos - 1}번째 자리의 부호 {d + e}는 체커보드에 없습니다")
                return sym

            def figures(self) -> str:
                out = ""
                fig = cb.to_code[FIGURE]
                while True:
                    pair = self.raw(2)
                    if pair is None:
                        return out
                    if pair == fig:
                        return out
                    if pair[0] != pair[1]:
                        raise ValueError(f"{self.pos - 1}번째 자리: 숫자 구간이 깨졌습니다")
                    out += pair[0]
        return R(digits)

    def describe(self) -> list[str]:
        lines = [f"■ 부호화: 스트래들링 체커보드 (열쇠 {self.key})",
                 "  첫 숫자가 한 자리 기호 숫자면 그것만 읽고, 줄 머리 숫자면 다음 숫자와 함께 읽는다.",
                 "  (숫자) … (숫자) 사이는 숫자를 두 번씩 겹쳐 적은 것. (암호책) 뒤 4자리는 암호책 번호.",
                 "  한 자리: " + "   ".join(f"{d} {self.to_symbol[d]}" for d in self.single_digits)]
        for r in self.row_digits:
            cells = [f"{r}{c} {self.to_symbol[r + c]}" for c in "0123456789" if r + c in self.to_symbol]
            lines.append("  " + "   ".join(cells))
        return lines


def make_encoder(name: str = "jamo", key: str = DEFAULT_CODEBOOK_KEY) -> _Encoder:
    if name == "jamo":
        return JamoEncoder(make_codebook(key))
    if name == "checkerboard":
        return Checkerboard(key)
    raise ValueError("부호화는 jamo 또는 checkerboard 입니다")
