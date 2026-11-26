import os
import tracemalloc
import unittest

from Crypto.Cipher import AES

from src.aead import AuthenticationError
from src.modes.gcm import GCM, decrypt_gcm, encrypt_gcm

KEY = "2b7e151628aed2a6abf7158809cf4f3c"
PLAINTEXT = b"CryptoCore sprint 6: GCM + AAD.\n\x00\x01\xff" * 3  # не кратно 16

# nist SP 800-38D, тестовые случаи 1-4
NIST_CASES = [
    (
        "00000000000000000000000000000000", "000000000000000000000000", "", "",
        "", "58e2fccefa7e3061367f1d57a4e7455a",
    ),
    (
        "00000000000000000000000000000000", "000000000000000000000000", "00" * 16, "",
        "0388dace60b6a392f328c2b971b2fe78", "ab6e47d42cec13bdf53a67b21257bddf",
    ),
    (
        "feffe9928665731c6d6a8f9467308308", "cafebabefacedbaddecaf888",
        "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
        "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255", "",
        "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e"
        "21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091473f5985",
        "4d5c2af327cd64a62cf35abd2ba6fab4",
    ),
    (
        "feffe9928665731c6d6a8f9467308308", "cafebabefacedbaddecaf888",
        "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
        "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
        "feedfacedeadbeeffeedfacedeadbeefabaddad2",
        "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e"
        "21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091",
        "5bc94fbc3221a5db94fae95ae7121a47",
    ),
]


class TestGCMNIST(unittest.TestCase):
    def test_nist_vectors(self):  # test-1
        for i, (key, nonce, plaintext, aad, ciphertext, tag) in enumerate(NIST_CASES, 1):
            with self.subTest(case=i):
                key, nonce = bytes.fromhex(key), bytes.fromhex(nonce)
                plaintext, aad = bytes.fromhex(plaintext), bytes.fromhex(aad)
                blob = GCM(key, nonce).encrypt(plaintext, aad)
                self.assertEqual(blob[:12], nonce)
                self.assertEqual(blob[12:-16].hex(), ciphertext)
                self.assertEqual(blob[-16:].hex(), tag)
                self.assertEqual(GCM(key).decrypt(blob, aad), plaintext)

    def test_non_96_bit_nonce(self):  # aead-4: другие длины nonce через GHASH
        key, plaintext, aad = bytes.fromhex(KEY), PLAINTEXT, b"aad"
        for length in (8, 16, 32):
            with self.subTest(nonce_length=length):
                nonce = bytes(range(length))
                reference = AES.new(key, AES.MODE_GCM, nonce=nonce)
                reference.update(aad)
                ciphertext, tag = reference.encrypt_and_digest(plaintext)
                blob = GCM(key, nonce).encrypt(plaintext, aad)
                self.assertEqual(blob, nonce + ciphertext + tag)
                self.assertEqual(GCM(key, nonce).decrypt(blob, aad), plaintext)

    def test_reference_compatibility(self):  # test-8 (эталон pycryptodome)
        key, nonce = bytes.fromhex(KEY), bytes.fromhex("cafebabefacedbaddecaf888")
        plaintext, aad = PLAINTEXT, b"associated data"
        reference = AES.new(key, AES.MODE_GCM, nonce=nonce)
        reference.update(aad)
        ciphertext, tag = reference.encrypt_and_digest(plaintext)
        self.assertEqual(encrypt_gcm(plaintext, key, aad, nonce), nonce + ciphertext + tag)

        check = AES.new(key, AES.MODE_GCM, nonce=nonce)
        check.update(aad)
        self.assertEqual(check.decrypt_and_verify(ciphertext, tag), plaintext)


class TestGCMSecurity(unittest.TestCase):
    def setUp(self):
        self.key = os.urandom(16)
        self.nonce = os.urandom(12)
        self.aad = b"correct aad"
        self.plaintext = b"secret message" * 5
        self.blob = GCM(self.key, self.nonce).encrypt(self.plaintext, self.aad)

    def test_round_trip(self):  # test-2, TEST-6
        for aad in (b"", b"x", b"x" * 15, b"x" * 16, b"x" * 17, b"x" * 100):
            for length in (0, 1, 15, 16, 17, 1000):
                with self.subTest(aad=len(aad), length=length):
                    plaintext = (bytes(range(256)) * 4)[:length]
                    blob = GCM(self.key, self.nonce).encrypt(plaintext, aad)
                    self.assertEqual(GCM(self.key).decrypt(blob, aad), plaintext)

    def test_wrong_aad(self):  # test-3
        with self.assertRaises(AuthenticationError):
            GCM(self.key, self.nonce).decrypt(self.blob, b"wrong aad")

    def test_ciphertext_tamper(self):  # test-4
        tampered = bytearray(self.blob)
        tampered[12] ^= 1  # первый байт шифртекста
        with self.assertRaises(AuthenticationError):
            GCM(self.key).decrypt(bytes(tampered), self.aad)

    def test_tag_tamper(self):  # test-4
        tampered = bytearray(self.blob)
        tampered[-1] ^= 1
        with self.assertRaises(AuthenticationError):
            GCM(self.key).decrypt(bytes(tampered), self.aad)

    def test_wrong_key(self):
        with self.assertRaises(AuthenticationError):
            GCM(os.urandom(16)).decrypt(self.blob, self.aad)

    def test_truncated_data(self):
        for data in (b"", self.blob[:10], self.blob[:27]):
            with self.subTest(length=len(data)):
                with self.assertRaises(ValueError):
                    GCM(self.key).decrypt(data, self.aad)

    def test_nonce_unique(self):  # test-5
        gcm = GCM(self.key)  # один объект: каждый encrypt() обязан взять новый nonce
        nonces = {gcm.encrypt(b"")[:12] for _ in range(1000)}
        self.assertEqual(len(nonces), 1000)

    def test_large_aad_in_chunks(self):  # test-7
        def aad_chunks():
            for _ in range(128):  # 1 МБ, но в память целиком не собирается
                yield b"\x5a" * 8192

        tracemalloc.start()
        blob = GCM(self.key, self.nonce).encrypt(b"payload", aad_chunks())
        _, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        self.assertLess(peak, 2 * 1024 * 1024)
        self.assertEqual(GCM(self.key, self.nonce).decrypt(blob, aad_chunks()), b"payload")


if __name__ == "__main__":
    unittest.main()
