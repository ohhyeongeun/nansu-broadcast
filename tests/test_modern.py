import unittest

from nansu import modern
from tests.helpers import FAST

DATA = "비밀 아닌 시험 문장입니다. 1234".encode()


class PassphraseTest(unittest.TestCase):
    def test_round_trip_both_algs(self):
        for alg in modern.ALGS:
            blob = modern.seal_with_passphrase(DATA, "옳은 열쇠 문장", alg, FAST)
            self.assertEqual(modern.open_sealed(blob, passphrase="옳은 열쇠 문장"), DATA)
            self.assertIn(alg, modern.describe(blob))

    def test_wrong_passphrase(self):
        blob = modern.seal_with_passphrase(DATA, "a", params=FAST)
        with self.assertRaises(modern.DecryptError):
            modern.open_sealed(blob, passphrase="b")

    def test_tamper_detected(self):
        blob = bytearray(modern.seal_with_passphrase(DATA, "a", params=FAST))
        for pos in (len(blob) - 1, 20, 8):   # 암호문, 소금, 매개변수
            t = bytearray(blob)
            t[pos] ^= 1
            with self.subTest(pos=pos), self.assertRaises(modern.DecryptError):
                modern.open_sealed(bytes(t), passphrase="a")

    def test_fresh_salt_and_nonce(self):
        a = modern.seal_with_passphrase(DATA, "a", params=FAST)
        b = modern.seal_with_passphrase(DATA, "a", params=FAST)
        self.assertNotEqual(a, b)

    def test_armor(self):
        blob = modern.seal_with_passphrase(DATA, "a", params=FAST)
        self.assertEqual(modern.dearmor(modern.armor(blob)), blob)

    def test_garbage(self):
        with self.assertRaises(modern.DecryptError):
            modern.open_sealed(b"hello world", passphrase="a")
        blob = modern.seal_with_passphrase(DATA, "a", params=FAST)
        with self.assertRaises(modern.DecryptError):
            modern.open_sealed(blob[:30], passphrase="a")


class HybridTest(unittest.TestCase):
    def test_round_trip(self):
        priv, pub = modern.generate_keypair()
        self.assertEqual(len(pub), modern.PUB_LEN)
        for alg in modern.ALGS:
            blob = modern.seal_to_public_key(DATA, pub, alg)
            self.assertEqual(modern.open_sealed(blob, private_key=priv), DATA)

    def test_wrong_key(self):
        _, pub = modern.generate_keypair()
        other, _ = modern.generate_keypair()
        blob = modern.seal_to_public_key(DATA, pub)
        with self.assertRaises(modern.DecryptError):
            modern.open_sealed(blob, private_key=other)

    def test_tamper_kem_ciphertext(self):
        priv, pub = modern.generate_keypair()
        blob = bytearray(modern.seal_to_public_key(DATA, pub))
        blob[8 + 32 + 100] ^= 1
        with self.assertRaises(modern.DecryptError):
            modern.open_sealed(bytes(blob), private_key=priv)

    def test_key_text(self):
        priv, pub = modern.generate_keypair()
        self.assertEqual(modern.key_from_text(modern.key_to_text(priv, "private"), "private"), priv)
        self.assertEqual(modern.key_from_text(modern.key_to_text(pub, "public"), "public"), pub)
        with self.assertRaises(ValueError):
            modern.key_from_text(modern.key_to_text(pub, "public"), "private")


if __name__ == "__main__":
    unittest.main()
