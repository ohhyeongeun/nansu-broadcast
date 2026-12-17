"""층 잇기.

보내기:  글 ─(부호화+손 암호)→ 숫자 전문 ─(현대 암호)→ 봉인 ─→ 방송문 / 포장 글자 / PNG / WAV
받기:    그 반대

어느 층이든 빼도 됩니다. 예)
- 손 암호만:              글 → 숫자 → 페지·번 방송문
- 현대 암호 + 그림:        글 → 봉인 → PNG
- 손 암호 + 현대 암호 + 소리: 글 → 숫자 전문 → 봉인 → WAV
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from . import audio, broadcast, chain, handcipher, modern, stego
from .codebook import DEFAULT_CODEBOOK_KEY
from .encoding import make_encoder
from .phrases import PhraseBook


@dataclass
class HandLayer:
    method: str                          # "seed" | "refs" | "otp"
    seed: str | None = None
    refs: list[str] = field(default_factory=list)
    encoding: str = "jamo"               # "jamo" | "checkerboard"
    codebook_key: str = DEFAULT_CODEBOOK_KEY
    phrases: PhraseBook | None = None
    pad_digits: str | None = None        # 풀 때 (otp)
    call_sign: str | None = None

    def resolved_seed(self) -> str:
        if self.method == "refs":
            return chain.validate_seed(chain.seed_from_refs(self.refs))
        return chain.validate_seed(self.seed or "")

    def encoder(self):
        return make_encoder(self.encoding, self.codebook_key)


@dataclass
class LockLayer:
    passphrase: str | None = None
    public_key: bytes | None = None
    private_key: bytes | None = None
    alg: str = "chacha20-poly1305"
    argon2: modern.Argon2Params = field(default_factory=modern.Argon2Params)


@dataclass
class SendResult:
    text_out: str | None = None      # 방송문, 묶음 전문, 포장 글자
    sheet: str | None = None         # 손 암호 해독표 (받는 사람만)
    file_path: str | None = None     # PNG 또는 WAV
    seconds: float | None = None     # WAV 길이


OUTPUTS = ("script", "groups", "armor", "plain", "image", "wav")


def hand_encrypt(text: str, hand: HandLayer) -> tuple[broadcast.Message, str]:
    enc = hand.encoder()
    if hand.method in ("seed", "refs"):
        seed = hand.resolved_seed()
        body = handcipher.encrypt_with_seed(text, seed, enc, hand.phrases)
        msg = broadcast.Message(body, call_sign=hand.call_sign)
        sheet = broadcast.decode_sheet(enc.describe(), seed=seed,
                                       refs=hand.refs if hand.method == "refs" else None,
                                       phrases=hand.phrases.by_code if hand.phrases else None)
    elif hand.method == "otp":
        body, pad = handcipher.encrypt_with_pad(text, enc, hand.phrases)
        msg = broadcast.Message(body, call_sign=hand.call_sign, indicator=pad.indicator)
        sheet = broadcast.decode_sheet(enc.describe(), pad_digits=pad.digits, indicator=pad.indicator,
                                       phrases=hand.phrases.by_code if hand.phrases else None)
    else:
        raise ValueError("손 암호 방식은 seed, refs, otp 중 하나입니다")
    return msg, sheet


def hand_decrypt(msg: broadcast.Message, hand: HandLayer) -> str:
    enc = hand.encoder()
    if hand.method in ("seed", "refs"):
        return handcipher.decrypt_with_seed(msg.body, hand.resolved_seed(), enc, hand.phrases)
    if hand.method == "otp":
        if not hand.pad_digits:
            raise ValueError("일회용 난수표가 필요합니다")
        return handcipher.decrypt_with_pad(msg.body, hand.pad_digits, enc, hand.phrases)
    raise ValueError("손 암호 방식은 seed, refs, otp 중 하나입니다")


def send(text: str, *, hand: HandLayer | None = None, lock: LockLayer | None = None,
         output: str = "script", cover: str | None = None, out_path: str | None = None,
         scatter_key: str | None = None, call_sign: str | None = None,
         recipient: str = "15호 탐사대원", subject: str = "물리", repeat: int = 2,
         ecc: int = audio.DEFAULT_ECC) -> SendResult:
    if output not in OUTPUTS:
        raise ValueError(f"출력 형식은 {', '.join(OUTPUTS)} 중 하나입니다")
    res = SendResult()
    payload_text = text
    msg = None
    if hand:
        if call_sign and not hand.call_sign:
            hand.call_sign = call_sign
        msg, res.sheet = hand_encrypt(text, hand)
        payload_text = broadcast.render(msg, style="groups")

    blob = None
    if lock:
        data = payload_text.encode("utf-8")
        if lock.public_key:
            blob = modern.seal_to_public_key(data, lock.public_key, lock.alg)
        elif lock.passphrase:
            blob = modern.seal_with_passphrase(data, lock.passphrase, lock.alg, lock.argon2)
        else:
            raise ValueError("현대 암호 층에는 암호문 열쇠나 공개키가 필요합니다")

    if output in ("image", "wav") and blob is None and not hand:
        raise ValueError("숨기거나 소리로 내보내기 전에 암호 층(손 암호나 현대 암호)을 하나 이상 쓰세요")
    payload = blob if blob is not None else payload_text.encode("utf-8")

    if output == "image":
        if not (cover and out_path):
            raise ValueError("그림 숨기기에는 바탕 그림과 결과 PNG 경로가 필요합니다")
        stego.embed(cover, payload, out_path, scatter_key=scatter_key, allow_plain=True)
        res.file_path = out_path
    elif output == "wav":
        if not out_path:
            raise ValueError("WAV 결과 경로가 필요합니다")
        res.seconds = audio.encode_wav(payload, out_path, ecc)
        res.file_path = out_path
    elif output in ("script", "groups"):
        if blob is not None:
            m = broadcast.Message(broadcast.bytes_to_digits(blob), call_sign=call_sign)
        elif msg is not None:
            m = msg
        else:
            raise ValueError("방송으로 내보내려면 손 암호나 현대 암호 층이 하나는 있어야 합니다")
        res.text_out = broadcast.render(m, style=output, recipient=recipient, subject=subject,
                                        repeat=repeat)
    elif output == "armor":
        if blob is None:
            raise ValueError("armor 포장은 현대 암호 층이 있어야 합니다")
        res.text_out = modern.armor(blob)
    else:  # plain
        res.text_out = payload_text if payload_text.endswith("\n") else payload_text + "\n"
    return res


def receive(*, text_in: str | None = None, image: str | None = None, wav: str | None = None,
            hand: HandLayer | None = None, lock: LockLayer | None = None,
            scatter_key: str | None = None, verify: bool = True) -> str:
    if image:
        raw = stego.extract(image, scatter_key=scatter_key)
    elif wav:
        raw = audio.decode_wav(wav)
    elif text_in is not None:
        raw = None
    else:
        raise ValueError("받은 글, 그림, 소리 가운데 하나가 필요합니다")

    if lock:
        if raw is None:
            if modern.ARMOR_BEGIN in text_in:
                raw = modern.dearmor(text_in)
            else:
                raw = broadcast.digits_to_bytes(broadcast.parse(text_in, verify).body)
        payload_text = modern.open_sealed(raw, passphrase=lock.passphrase,
                                          private_key=lock.private_key).decode("utf-8")
    else:
        if raw is not None:
            if raw.startswith(modern.MAGIC):
                raise ValueError("현대 암호로 잠긴 내용입니다. 암호문 열쇠나 개인키를 주세요")
            payload_text = raw.decode("utf-8")
        else:
            payload_text = text_in

    if not hand:
        return payload_text.rstrip("\n")
    return hand_decrypt(broadcast.parse(payload_text, verify), hand)


def pad_from_sheet(sheet: str) -> str:
    """해독표에서 일회용 난수표 숫자만 읽어 옵니다."""
    marker = "■ 일회용 난수표"
    if marker not in sheet:
        raise ValueError("해독표에 일회용 난수표가 없습니다")
    digits = []
    for line in sheet.split(marker, 1)[1].splitlines()[1:]:
        if not line.strip() or not re.fullmatch(r"[\d ]+", line.strip()):
            break
        digits.append(re.sub(r"\D", "", line))
    return "".join(digits)
