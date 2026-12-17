"""암호책(코드북): 자주 쓰는 낱말·문장을 4자리 번호 하나로 줄입니다.

기본 암호책은 날씨·약속·일정 같은 평범한 말만 담은 예시입니다. 직접 만든 암호책은
{"번호": "문구"} 꼴의 JSON 파일로 줄 수 있습니다 (번호는 0000~9999).
"""

from __future__ import annotations

import json
from pathlib import Path

DEFAULT_PHRASES: dict[str, str] = {
    "0001": "오늘", "0002": "내일", "0003": "모레", "0004": "아침", "0005": "저녁",
    "0006": "오전", "0007": "오후", "0008": "만납시다", "0009": "도착했습니다",
    "0010": "출발합니다", "0011": "확인했습니다", "0012": "취소합니다", "0013": "기다리십시오",
    "0014": "연락하십시오", "0015": "다시 보내십시오", "0016": "날씨", "0017": "맑음",
    "0018": "흐림", "0019": "비", "0020": "눈", "0021": "도서관", "0022": "정류장",
    "0023": "학교", "0024": "복습과제", "0025": "시험", "0026": "수고하셨습니다",
    "0027": "이상입니다", "0028": "축하합니다", "0029": "감사합니다", "0030": "갤러리",
}


class PhraseBook:
    def __init__(self, entries: dict[str, str]):
        self.by_code: dict[str, str] = {}
        for code, text in entries.items():
            if not (len(code) == 4 and code.isdigit() and code.isascii()):
                raise ValueError(f"암호책 번호는 4자리 숫자여야 합니다: {code!r}")
            if not text:
                raise ValueError(f"암호책 {code}의 문구가 비었습니다")
            self.by_code[code] = text
        self.by_text = {t: c for c, t in self.by_code.items()}
        if len(self.by_text) != len(self.by_code):
            raise ValueError("같은 문구가 두 번 들어 있습니다")
        self._longest_first = sorted(self.by_text, key=len, reverse=True)

    @classmethod
    def default(cls) -> "PhraseBook":
        return cls(DEFAULT_PHRASES)

    @classmethod
    def from_file(cls, path: str) -> "PhraseBook":
        return cls(json.loads(Path(path).read_text(encoding="utf-8")))

    def tokenize(self, text: str) -> list[tuple[str, str]]:
        """('phrase', 번호) 또는 ('char', 글자) 목록. 긴 문구부터 맞춥니다."""
        out: list[tuple[str, str]] = []
        i = 0
        while i < len(text):
            for t in self._longest_first:
                if text.startswith(t, i):
                    out.append(("phrase", self.by_text[t]))
                    i += len(t)
                    break
            else:
                out.append(("char", text[i]))
                i += 1
        return out

    def lookup(self, code: str) -> str:
        try:
            return self.by_code[code]
        except KeyError:
            raise ValueError(f"암호책에 {code}번이 없습니다") from None
