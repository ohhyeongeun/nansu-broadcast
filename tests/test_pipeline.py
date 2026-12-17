import itertools
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from nansu import modern, pipeline
from nansu.phrases import PhraseBook
from tests.helpers import FAST, SAMPLE, make_cover

ROOT = Path(__file__).resolve().parent.parent


class PipelineTest(unittest.TestCase):
    """층 조합마다 보내고 받아서 원문이 그대로 나오는지 확인."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.cover = make_cover(os.path.join(self.tmp.name, "cover.png"), size=(220, 200))
        self.priv, self.pub = modern.generate_keypair()

    def tearDown(self):
        self.tmp.cleanup()

    def hands(self):
        yield None
        for method, encoding, phrases in itertools.product(
                ("seed", "refs", "otp"), ("jamo", "checkerboard"), (None, PhraseBook.default())):
            yield dict(method=method, encoding=encoding, phrases=phrases, seed="8402917365",
                       refs=["2019가합1234", "77쪽 12행"], codebook_key="1618033988")

    def locks(self):
        yield None, None
        yield (pipeline.LockLayer(passphrase="열쇠 문장", argon2=FAST),
               pipeline.LockLayer(passphrase="열쇠 문장"))
        yield (pipeline.LockLayer(public_key=self.pub, alg="aes-256-gcm"),
               pipeline.LockLayer(private_key=self.priv))

    def test_all_combinations(self):
        n = 0
        for hand_kw in self.hands():
            for lock_s, lock_r in self.locks():
                for output in ("script", "groups", "armor", "plain", "image", "wav"):
                    if output == "armor" and lock_s is None:
                        continue
                    if output in ("image", "wav") and lock_s is None and hand_kw is None:
                        continue
                    if output in ("script", "groups") and lock_s is None and hand_kw is None:
                        continue
                    if output == "plain" and lock_s is not None:
                        continue
                    if output == "wav" and lock_s is not None and lock_s.public_key:
                        continue  # 공개키 봉인은 1.1 KB라 소리가 길어짐: 아래에서 따로 한 번
                    with self.subTest(hand=hand_kw and (hand_kw["method"], hand_kw["encoding"],
                                                        bool(hand_kw["phrases"])),
                                      lock=bool(lock_s), output=output):
                        out = os.path.join(self.tmp.name, f"o{n}.{'wav' if output == 'wav' else 'png'}")
                        hand_s = pipeline.HandLayer(**hand_kw) if hand_kw else None
                        res = pipeline.send(SAMPLE, hand=hand_s, lock=lock_s, output=output,
                                            cover=self.cover, out_path=out, call_sign="604")
                        hand_r = pipeline.HandLayer(**hand_kw) if hand_kw else None
                        if hand_r and hand_r.method == "otp":
                            hand_r.pad_digits = pipeline.pad_from_sheet(res.sheet)
                        got = pipeline.receive(
                            text_in=res.text_out,
                            image=out if output == "image" else None,
                            wav=out if output == "wav" else None,
                            hand=hand_r, lock=lock_r)
                        expect = SAMPLE if not hand_kw else " ".join(SAMPLE.split())
                        self.assertEqual(got, expect)
                        n += 1
        self.assertGreater(n, 100)

    def test_hybrid_into_wav(self):
        out = os.path.join(self.tmp.name, "k.wav")
        hand = dict(method="seed", seed="55501234567")
        pipeline.send("짧은 시험", hand=pipeline.HandLayer(**hand),
                      lock=pipeline.LockLayer(public_key=self.pub), output="wav", out_path=out)
        got = pipeline.receive(wav=out, hand=pipeline.HandLayer(**hand),
                               lock=pipeline.LockLayer(private_key=self.priv))
        self.assertEqual(got, "짧은 시험")

    def test_sealed_needs_key(self):
        out = os.path.join(self.tmp.name, "s.png")
        pipeline.send(SAMPLE, lock=pipeline.LockLayer(passphrase="x", argon2=FAST),
                      output="image", cover=self.cover, out_path=out)
        with self.assertRaises(ValueError):
            pipeline.receive(image=out)


class CliTest(unittest.TestCase):
    def run_cli(self, *args, stdin=None, env=None):
        e = dict(os.environ, PYTHONPATH=str(ROOT), **(env or {}))
        return subprocess.run([sys.executable, "-m", "nansu", *args], input=stdin, text=True,
                              capture_output=True, env=e, cwd=self.dir, check=True)

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def test_otp_checkerboard_script(self):
        out = self.run_cli("send", SAMPLE, "--hand", "otp", "--encoding", "checkerboard",
                           "--phrasebook", "default", "--sheet", "sheet.txt", "--call-sign", "331").stdout
        self.assertIn("페지", out)
        back = self.run_cli("receive", "--hand", "otp", "--encoding", "checkerboard",
                            "--phrasebook", "default", "--sheet", "sheet.txt", stdin=out).stdout
        self.assertEqual(back.strip(), " ".join(SAMPLE.split()))

    def test_refs_passphrase_image(self):
        make_cover(os.path.join(self.dir, "c.png"), size=(200, 200))
        env = {"NANSU_PW": "시험용 열쇠 문장"}
        common = ["--hand", "refs", "--ref", "2019가합1234", "--ref", "88-17"]
        self.run_cli("send", SAMPLE, *common, "--lock", "passphrase", "--passphrase-env", "NANSU_PW",
                     "--cover", "c.png", "--out", "o.png", env=env)
        back = self.run_cli("receive", *common, "--lock", "passphrase", "--passphrase-env",
                            "NANSU_PW", "--image", "o.png", env=env).stdout
        self.assertEqual(back.strip(), " ".join(SAMPLE.split()))

    def test_pubkey_armor(self):
        self.run_cli("keygen", "me")
        self.assertEqual(os.stat(os.path.join(self.dir, "me.key")).st_mode & 0o777, 0o600)
        armored = self.run_cli("send", SAMPLE, "--lock", "pubkey", "--to", "me.pub",
                               "--format", "armor").stdout
        self.assertIn("BEGIN NANSU MESSAGE", armored)
        back = self.run_cli("receive", "--lock", "pubkey", "--key", "me.key", stdin=armored).stdout
        self.assertEqual(back.strip(), SAMPLE)

    def test_dummy_keystream_table(self):
        self.assertIn("검사", self.run_cli("dummy", "--groups", "5").stdout)
        self.assertEqual(self.run_cli("keystream", "--seed", "12345", "-n", "10").stdout.strip(),
                         "3579882676")
        self.assertIn("체커보드", self.run_cli("table", "--encoding", "checkerboard").stdout)


if __name__ == "__main__":
    unittest.main()
