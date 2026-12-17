import os
import random
import tempfile
import unittest

from PIL import Image

from nansu import audio, modern, stego
from tests.helpers import FAST, make_cover


class StegoTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name
        self.blob = modern.seal_with_passphrase(b"hidden message " * 20, "k", params=FAST)

    def tearDown(self):
        self.tmp.cleanup()

    def p(self, name):
        return os.path.join(self.dir, name)

    def test_round_trip_rgb_and_rgba(self):
        for mode in ("RGB", "RGBA"):
            cover = make_cover(self.p(f"c_{mode}.png"), mode=mode)
            out = self.p(f"o_{mode}.png")
            stego.embed(cover, self.blob, out)
            self.assertEqual(stego.extract(out), self.blob)
            a, b = Image.open(cover), Image.open(out)
            self.assertEqual(a.mode, b.mode)
            diff = max(abs(x - y) for pa, pb in zip(a.getdata(), b.getdata()) for x, y in zip(pa, pb))
            self.assertLessEqual(diff, 1)
            if mode == "RGBA":
                self.assertEqual([px[3] for px in a.getdata()], [px[3] for px in b.getdata()])

    def test_scatter_key(self):
        cover = make_cover(self.p("c.png"))
        out = self.p("o.png")
        stego.embed(cover, self.blob, out, scatter_key="흩뿌리기")
        self.assertEqual(stego.extract(out, scatter_key="흩뿌리기"), self.blob)
        with self.assertRaises(ValueError):
            stego.extract(out)
        with self.assertRaises(ValueError):
            stego.extract(out, scatter_key="다른 열쇠")

    def test_jpeg_cover_ok_but_png_output_required(self):
        cover = self.p("c.jpg")
        Image.open(make_cover(self.p("c.png"))).save(cover, quality=90)
        out = self.p("o.png")
        stego.embed(cover, self.blob, out)
        self.assertEqual(stego.extract(out), self.blob)
        with self.assertRaises(ValueError):
            stego.embed(cover, self.blob, self.p("o.jpg"))

    def test_jpeg_recompression_destroys(self):
        cover = make_cover(self.p("c.png"))
        out = self.p("o.png")
        stego.embed(cover, self.blob, out)
        Image.open(out).save(self.p("re.jpg"), quality=95)
        Image.open(self.p("re.jpg")).save(self.p("re.png"))
        with self.assertRaises(ValueError):
            stego.extract(self.p("re.png"))

    def test_capacity(self):
        cover = make_cover(self.p("small.png"), size=(10, 10))
        self.assertEqual(stego.capacity(cover), 10 * 10 * 3 // 8 - 8)
        with self.assertRaises(stego.CapacityError):
            stego.embed(cover, self.blob, self.p("o.png"))

    def test_plain_refused_by_default(self):
        cover = make_cover(self.p("c.png"))
        with self.assertRaises(ValueError):
            stego.embed(cover, b"plain text", self.p("o.png"))
        stego.embed(cover, b"plain text", self.p("o.png"), allow_plain=True)
        self.assertEqual(stego.extract(self.p("o.png")), b"plain text")

    def test_no_payload(self):
        cover = make_cover(self.p("c.png"))
        with self.assertRaises(ValueError):
            stego.extract(cover)


class AudioTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.wav = os.path.join(self.tmp.name, "t.wav")

    def tearDown(self):
        self.tmp.cleanup()

    def test_clean_round_trip(self):
        for data in (b"", b"x", bytes(range(256)) * 2):
            audio.encode_wav(data, self.wav)
            self.assertEqual(audio.decode_wav(self.wav), data)

    def test_noise_and_burst_corrected(self):
        data = "잡음 속에서도 살아남는 방송".encode() * 4
        audio.encode_wav(data, self.wav, ecc=32)
        s = audio.read_samples(self.wav)
        rnd = random.Random(7)
        noisy = [x + rnd.gauss(0, 0.3) for x in s]
        # 군데군데 기호 여섯 개를 완전히 망가뜨림
        for k in range(6):
            start = (len(audio.PREAMBLE) + 120 + k * 41) * audio.SYMBOL_SAMPLES
            for i in range(start, start + audio.SYMBOL_SAMPLES):
                noisy[i] = rnd.uniform(-1, 1)
        self.assertEqual(audio.decode_samples(noisy), data)

    def test_too_many_errors(self):
        data = b"a" * 50
        audio.encode_wav(data, self.wav, ecc=4)
        s = audio.read_samples(self.wav)
        rnd = random.Random(3)
        for k in range(30):
            start = (len(audio.PREAMBLE) + 90 + k * 3) * audio.SYMBOL_SAMPLES
            for i in range(start, start + audio.SYMBOL_SAMPLES):
                s[i] = rnd.uniform(-1, 1)
        try:
            out = audio.decode_samples(s)
        except ValueError:
            return
        self.assertNotEqual(out, data)

    def test_truncated(self):
        audio.encode_wav(b"hello" * 30, self.wav)
        s = audio.read_samples(self.wav)
        with self.assertRaises(ValueError):
            audio.decode_samples(s[: len(s) // 2])


if __name__ == "__main__":
    unittest.main()
