import unittest

from nansu import chain, handcipher
from nansu.codebook import SYMBOLS, keyed_shuffle, make_codebook
from nansu.encoding import Checkerboard, JamoEncoder, make_encoder
from nansu.hangul import compose, decompose
from nansu.phrases import PhraseBook
from tests.helpers import SAMPLE


class HangulTest(unittest.TestCase):
    def test_all_syllables_round_trip(self):
        for cp in range(0xAC00, 0xD7A4):
            ch = chr(cp)
            self.assertEqual(compose(*decompose(ch)), ch)

    def test_example(self):
        self.assertEqual(decompose("닭"), ("ㄷ", "ㅏ", "ㄺ"))
        self.assertEqual(decompose("가"), ("ㄱ", "ㅏ", ""))


class ChainTest(unittest.TestCase):
    def test_known_vector(self):
        # 1 2 3 4 5 → 3 5 7 9 8 8 2 6 7 6
        self.assertEqual(chain.keystream("12345", 10), "3579882676")

    def test_long_stream_is_stable(self):
        a = chain.keystream("9081726354", 10000)
        self.assertEqual(a[:50], chain.keystream("9081726354", 50))
        self.assertEqual(len(a), 10000)

    def test_seed_from_refs(self):
        self.assertEqual(chain.seed_from_refs(["2019가합1234", "77-12"]), "201912347712")

    def test_short_seed_rejected(self):
        with self.assertRaises(ValueError):
            chain.keystream("123", 5)


class CodebookTest(unittest.TestCase):
    def test_bijection_and_determinism(self):
        a, b = make_codebook("5551234567"), make_codebook("5551234567")
        self.assertEqual(a.to_code, b.to_code)
        self.assertEqual(len(set(a.to_code.values())), len(SYMBOLS))
        self.assertNotEqual(a.to_code, make_codebook("5551234568").to_code)

    def test_keyed_shuffle_is_permutation(self):
        items = list(range(100))
        self.assertEqual(sorted(keyed_shuffle(items, "00000")), items)


class EncodingTest(unittest.TestCase):
    TEXTS = [SAMPLE, "가", "닭볶음탕 2인분, 맞죠?", "뷁 쀍 똠얌꿍 - 끝.",
             "2026년 12월 17일", "띄어쓰기   여러   번"]

    def test_round_trip_both_encoders(self):
        pb = PhraseBook.default()
        for enc in (make_encoder("jamo", "1234567"), make_encoder("checkerboard", "1234567")):
            for t in self.TEXTS:
                expect = " ".join(t.split())
                for phrases in (None, pb):
                    with self.subTest(enc=enc.name, text=t, phrases=bool(phrases)):
                        digits = enc.pad(enc.encode(t, phrases))
                        self.assertEqual(len(digits) % 5, 0)
                        self.assertEqual(enc.decode(digits, phrases), expect)

    def test_checkerboard_is_shorter(self):
        jamo, cb = JamoEncoder(), Checkerboard()
        self.assertLess(len(cb.encode(SAMPLE)), len(jamo.encode(SAMPLE)))

    def test_phrasebook_shortens(self):
        enc, pb = JamoEncoder(), PhraseBook.default()
        self.assertLess(len(enc.encode(SAMPLE, pb)), len(enc.encode(SAMPLE)))

    def test_checkerboard_singles_are_one_digit(self):
        cb = Checkerboard("8675309")
        self.assertEqual(len(cb.encode(" ")), 0)  # 앞쪽 띄움은 버림
        self.assertEqual(len(cb.encode("아")), 3)  # ㅇ ㅏ (없음) 모두 한 자리

    def test_unsupported_char(self):
        with self.assertRaises(ValueError):
            JamoEncoder().encode("hello")

    def test_phrase_needs_book(self):
        enc = JamoEncoder()
        digits = enc.encode("내일", PhraseBook.default())
        with self.assertRaises(ValueError):
            enc.decode(digits)


class HandCipherTest(unittest.TestCase):
    def test_seed_round_trip(self):
        for name in ("jamo", "checkerboard"):
            enc = make_encoder(name, "24681357")
            c = handcipher.encrypt_with_seed(SAMPLE, "73950284611", enc)
            self.assertEqual(handcipher.decrypt_with_seed(c, "73950284611", enc), SAMPLE)

    def test_wrong_seed_does_not_give_plaintext(self):
        enc = make_encoder()
        c = handcipher.encrypt_with_seed(SAMPLE, "73950284611", enc)
        try:
            out = handcipher.decrypt_with_seed(c, "73950284612", enc)
        except ValueError:
            return
        self.assertNotEqual(out, SAMPLE)

    def test_otp_round_trip_and_fresh_pads(self):
        enc = make_encoder("checkerboard")
        c1, pad1 = handcipher.encrypt_with_pad(SAMPLE, enc)
        c2, pad2 = handcipher.encrypt_with_pad(SAMPLE, enc)
        self.assertEqual(handcipher.decrypt_with_pad(c1, pad1.digits, enc), SAMPLE)
        self.assertNotEqual(pad1.digits, pad2.digits)
        self.assertNotEqual(c1, c2)
        self.assertEqual(len(pad1.digits), len(c1))

    def test_pad_reuse_leaks(self):
        """같은 난수표를 두 번 쓰면 두 암호문의 차이가 두 평문의 차이와 같아진다 (재사용 금지 이유)."""
        enc = make_encoder()
        c1, pad = handcipher.encrypt_with_pad("가나다라마바", enc)
        c2, _ = handcipher.encrypt_with_pad("가나다라마사", enc, pad=pad)
        p1 = enc.pad(enc.encode("가나다라마바"))
        p2 = enc.pad(enc.encode("가나다라마사"))
        n = min(len(p1), len(p2)) - 5
        self.assertEqual(handcipher.sub_mod10(c1, c2)[:n], handcipher.sub_mod10(p1, p2)[:n])


if __name__ == "__main__":
    unittest.main()
