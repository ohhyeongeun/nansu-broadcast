"""명령줄 도구: nansu ... (또는 python -m nansu ...)"""

from __future__ import annotations

import argparse
import getpass
import os
import sys
from pathlib import Path

from . import __version__, audio, broadcast, chain, modern, pipeline, stego
from .codebook import DEFAULT_CODEBOOK_KEY
from .encoding import make_encoder
from .phrases import PhraseBook


def _read_secret(env: str | None, prompt: str, confirm: bool) -> str:
    if env:
        val = os.environ.get(env)
        if not val:
            sys.exit(f"환경변수 {env}가 비어 있습니다")
        return val
    if not sys.stdin.isatty():
        sys.exit(f"{prompt}: 터미널에서 입력하거나 --passphrase-env 옵션으로 환경변수를 쓰세요")
    val = getpass.getpass(prompt + ": ")
    if confirm and getpass.getpass(prompt + " (한 번 더): ") != val:
        sys.exit("두 번 입력한 값이 다릅니다")
    return val


def _phrases(args) -> PhraseBook | None:
    if args.phrasebook == "none":
        return None
    if args.phrasebook == "default":
        return PhraseBook.default()
    return PhraseBook.from_file(args.phrasebook)


def _add_hand(p: argparse.ArgumentParser, receiving: bool) -> None:
    g = p.add_argument_group("손 암호 층 (부호화 + 난수 더하기)")
    g.add_argument("--hand", choices=["seed", "refs", "otp"],
                   help="otp: 일회용 난수표, seed: 씨앗수 사슬덧셈, refs: 참조 번호들로 씨앗수 만들기")
    g.add_argument("--seed", help="씨앗수 (5자리 이상 숫자)")
    g.add_argument("--ref", action="append", default=[], help="참조 번호 (여러 번, 순서도 열쇠)")
    g.add_argument("--encoding", choices=["jamo", "checkerboard"], default="jamo",
                   help="jamo: 자모 부호표(모두 2자리), checkerboard: 스트래들링 체커보드(짧아짐)")
    g.add_argument("--codebook-key", default=DEFAULT_CODEBOOK_KEY, help="부호표·체커보드를 섞는 열쇠 숫자")
    g.add_argument("--phrasebook", default="none",
                   help="암호책: none(기본), default(예시 암호책), 또는 JSON 파일 경로")
    g.add_argument("--sheet", help=("otp: 해독표 파일 (난수표를 읽어 옴)" if receiving
                                    else "해독표를 저장할 파일 (otp에서는 꼭 필요)"))


def _add_lock(p: argparse.ArgumentParser, receiving: bool) -> None:
    g = p.add_argument_group("현대 암호 층")
    g.add_argument("--lock", choices=["passphrase", "pubkey"],
                   help="passphrase: Argon2id + AEAD, pubkey: X25519 + ML-KEM-768 혼합")
    g.add_argument("--passphrase-env", metavar="VAR", help="암호문 열쇠를 이 환경변수에서 읽기 (없으면 물어봄)")
    if receiving:
        g.add_argument("--key", help="개인키 파일 (pubkey)")
    else:
        g.add_argument("--to", help="받는 사람 공개키 파일 (pubkey)")
        g.add_argument("--alg", choices=list(modern.ALGS), default="chacha20-poly1305")


def _add_carrier(p: argparse.ArgumentParser, receiving: bool) -> None:
    g = p.add_argument_group("숨기기·송출 층")
    if receiving:
        g.add_argument("--image", help="숨긴 내용이 든 PNG")
        g.add_argument("--wav", help="nansu가 만든 WAV")
    else:
        g.add_argument("--cover", help="바탕 그림 (그림 숨기기). 결과는 --out PNG")
        g.add_argument("--wav", action="store_true", help="MFSK 소리 파일로 내보내기. 결과는 --out WAV")
        g.add_argument("--ecc", type=int, default=audio.DEFAULT_ECC, help="리드-솔로몬 여유 바이트 (WAV)")
        g.add_argument("--out", help="결과 파일 경로")
    g.add_argument("--scatter-env", metavar="VAR", help="그림 흩뿌리기 열쇠를 이 환경변수에서 읽기")


def _hand(args, receiving: bool) -> pipeline.HandLayer | None:
    if not args.hand:
        return None
    h = pipeline.HandLayer(method=args.hand, seed=args.seed, refs=args.ref, encoding=args.encoding,
                           codebook_key=args.codebook_key, phrases=_phrases(args))
    if args.hand == "otp":
        if not args.sheet:
            sys.exit("otp 방식에는 --sheet 파일이 필요합니다")
        if receiving:
            h.pad_digits = pipeline.pad_from_sheet(Path(args.sheet).read_text(encoding="utf-8"))
    return h


def _lock(args, receiving: bool) -> pipeline.LockLayer | None:
    if not args.lock:
        return None
    if args.lock == "passphrase":
        return pipeline.LockLayer(passphrase=_read_secret(args.passphrase_env, "암호문 열쇠",
                                                          confirm=not receiving),
                                  alg=getattr(args, "alg", "chacha20-poly1305"))
    if receiving:
        if not args.key:
            sys.exit("--key 개인키 파일이 필요합니다")
        return pipeline.LockLayer(private_key=modern.key_from_text(
            Path(args.key).read_text(encoding="utf-8"), "private"))
    if not args.to:
        sys.exit("--to 공개키 파일이 필요합니다")
    return pipeline.LockLayer(public_key=modern.key_from_text(
        Path(args.to).read_text(encoding="utf-8"), "public"), alg=args.alg)


def _scatter(args) -> str | None:
    if not args.scatter_env:
        return None
    val = os.environ.get(args.scatter_env)
    if not val:
        sys.exit(f"환경변수 {args.scatter_env}가 비어 있습니다")
    return val


def cmd_send(args) -> None:
    if args.infile:
        text = Path(args.infile).read_text(encoding="utf-8")
    elif args.text is not None:
        text = args.text
    else:
        text = sys.stdin.read()
    text = text.strip()
    hand = _hand(args, receiving=False)
    lock = _lock(args, receiving=False)
    output = "image" if args.cover else "wav" if args.wav else args.format
    if output in ("image", "wav") and not args.out:
        sys.exit("--out 결과 파일 경로가 필요합니다")
    res = pipeline.send(text, hand=hand, lock=lock, output=output, cover=args.cover,
                        out_path=args.out, scatter_key=_scatter(args), call_sign=args.call_sign,
                        recipient=args.recipient, subject=args.subject, repeat=args.repeat,
                        ecc=args.ecc)
    if res.sheet:
        if args.sheet:
            Path(args.sheet).write_text(res.sheet, encoding="utf-8")
            print(f"해독표를 {args.sheet}에 저장했습니다. 받는 사람만 가져야 합니다.", file=sys.stderr)
            if hand and hand.method == "otp":
                print("일회용 난수표는 한 번만 쓰고 버리세요. 두 번 쓰면 암호가 무너집니다.", file=sys.stderr)
        else:
            print("(해독표가 필요하면 --sheet 파일을 주세요)", file=sys.stderr)
    if output == "image":
        print(f"{res.file_path}에 숨겼습니다. JPEG로 바꾸거나 메신저가 다시 압축하면 사라집니다.",
              file=sys.stderr)
    elif output == "wav":
        print(f"{res.file_path} ({res.seconds:.1f}초)를 만들었습니다.", file=sys.stderr)
    if res.text_out:
        sys.stdout.write(res.text_out)


def cmd_receive(args) -> None:
    text_in = None
    if not (args.image or args.wav):
        text_in = Path(args.infile).read_text(encoding="utf-8") if args.infile else sys.stdin.read()
    try:
        out = pipeline.receive(text_in=text_in, image=args.image, wav=args.wav,
                               hand=_hand(args, True), lock=_lock(args, True),
                               scatter_key=_scatter(args), verify=not args.no_verify)
    except modern.DecryptError as exc:
        sys.exit(str(exc))
    print(out)


def cmd_keygen(args) -> None:
    priv, pub = modern.generate_keypair()
    base = Path(args.name)
    priv_path, pub_path = Path(str(base) + ".key"), Path(str(base) + ".pub")
    if priv_path.exists() and not args.force:
        sys.exit(f"{priv_path}가 이미 있습니다 (--force로 덮어쓰기)")
    fd = os.open(priv_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(modern.key_to_text(priv, "private"))
    pub_path.write_text(modern.key_to_text(pub, "public"), encoding="utf-8")
    print(f"개인키: {priv_path} (남에게 주지 마세요)\n공개키: {pub_path} (보내는 사람에게 주세요)")


def cmd_dummy(args) -> None:
    msg = broadcast.dummy(args.groups, call_sign=args.call_sign, with_indicator=not args.no_indicator)
    sys.stdout.write(broadcast.render(msg, style=args.format, recipient=args.recipient,
                                      subject=args.subject, repeat=args.repeat))


def cmd_keystream(args) -> None:
    seed = chain.seed_from_refs(args.ref) if args.ref else args.seed
    if not seed:
        sys.exit("--seed 또는 --ref가 필요합니다")
    print(chain.keystream(seed, args.n))


def cmd_table(args) -> None:
    print("\n".join(make_encoder(args.encoding, args.codebook_key).describe()))


def cmd_capacity(args) -> None:
    print(f"{stego.capacity(args.image)} 바이트")


def _add_script_opts(p: argparse.ArgumentParser) -> None:
    p.add_argument("--format", choices=["script", "groups", "armor", "plain"], default="script",
                   help="script: 페지·번 방송문, groups: 5자리 묶음 전문, armor: 포장 글자")
    p.add_argument("--call-sign", help="호출부호 (숫자)")
    p.add_argument("--recipient", default="15호 탐사대원", help="방송문에서 부르는 이름")
    p.add_argument("--subject", default="물리", help="방송문의 과목 이름")
    p.add_argument("--repeat", type=int, default=2, help="본문을 몇 번 읽을지")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="nansu", description="난수방송 스타일 암호 놀이 도구 (교육·취미용)")
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("send", help="글을 암호로 바꿔 방송문·포장 글자·PNG·WAV로 내보내기")
    s.add_argument("text", nargs="?", help="보낼 글 (없으면 --in 파일이나 표준입력)")
    s.add_argument("--in", dest="infile", help="보낼 글이 든 파일")
    _add_script_opts(s)
    _add_hand(s, False); _add_lock(s, False); _add_carrier(s, False)
    s.set_defaults(func=cmd_send)

    r = sub.add_parser("receive", help="방송문·포장 글자·PNG·WAV 풀기")
    r.add_argument("--in", dest="infile", help="받은 방송문/글자 파일 (없으면 표준입력)")
    r.add_argument("--no-verify", action="store_true", help="묶음 수·검사숫자 확인 건너뛰기")
    _add_hand(r, True); _add_lock(r, True); _add_carrier(r, True)
    r.set_defaults(func=cmd_receive)

    k = sub.add_parser("keygen", help="공개키 모드용 열쇠쌍 만들기 (X25519 + ML-KEM-768)")
    k.add_argument("name", help="파일 이름 앞부분 (NAME.key, NAME.pub)")
    k.add_argument("--force", action="store_true")
    k.set_defaults(func=cmd_keygen)

    d = sub.add_parser("dummy", help="같은 형식의 가짜 방송(무작위 숫자) 만들기")
    d.add_argument("--groups", type=int, default=20)
    d.add_argument("--no-indicator", action="store_true")
    _add_script_opts(d)
    d.set_defaults(func=cmd_dummy, format="script")

    ks = sub.add_parser("keystream", help="사슬덧셈 난수 보기")
    ks.add_argument("--seed"); ks.add_argument("--ref", action="append", default=[])
    ks.add_argument("-n", type=int, default=50)
    ks.set_defaults(func=cmd_keystream)

    t = sub.add_parser("table", help="부호표나 체커보드 보기")
    t.add_argument("--encoding", choices=["jamo", "checkerboard"], default="jamo")
    t.add_argument("--codebook-key", default=DEFAULT_CODEBOOK_KEY)
    t.set_defaults(func=cmd_table)

    c = sub.add_parser("capacity", help="그림에 숨길 수 있는 바이트 수")
    c.add_argument("image")
    c.set_defaults(func=cmd_capacity)
    return p


def main(argv: list[str] | None = None) -> None:
    args = build_parser().parse_args(argv)
    try:
        args.func(args)
    except (ValueError, OSError) as exc:
        sys.exit(f"오류: {exc}")


if __name__ == "__main__":
    main()
