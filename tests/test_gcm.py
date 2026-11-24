import os
import shutil
import subprocess
import sys
import tempfile
import tracemalloc
import unittest

from Crypto.Cipher import AES

from src.aead import AuthenticationError
from src.modes.gcm import GCM, decrypt_gcm, encrypt_gcm

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
KEY = "2b7e151628aed2a6abf7158809cf4f3c"
PLAINTEXT = b"CryptoCore sprint 6: GCM + AAD.\n\x00\x01\xff" * 3  # не кратно 16

# NIST SP 800-38D, тестовые случаи 1-4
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


def run_cli(*args):
    return subprocess.run(
        [sys.executable, "-m", "src.cli_parser", "--algorithm", "aes", *args],
        cwd=PROJECT_ROOT, capture_output=True, text=True,
    )


class TestGCMNIST(unittest.TestCase):
    def test_nist_vectors(self):  # TEST-1
        for i, (key, nonce, plaintext, aad, ciphertext, tag) in enumerate(NIST_CASES, 1):
            with self.subTest(case=i):
                key, nonce = bytes.fromhex(key), bytes.fromhex(nonce)
                plaintext, aad = bytes.fromhex(plaintext), bytes.fromhex(aad)
                blob = GCM(key, nonce).encrypt(plaintext, aad)
                self.assertEqual(blob[:12], nonce)
                self.assertEqual(blob[12:-16].hex(), ciphertext)
                self.assertEqual(blob[-16:].hex(), tag)
                self.assertEqual(GCM(key).decrypt(blob, aad), plaintext)

    def test_non_96_bit_nonce(self):  # AEAD-4: другие длины nonce через GHASH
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

    def test_reference_compatibility(self):  # TEST-8 (эталон pycryptodome)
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

    def test_round_trip(self):  # TEST-2, TEST-6
        for aad in (b"", b"x", b"x" * 15, b"x" * 16, b"x" * 17, b"x" * 100):
            for length in (0, 1, 15, 16, 17, 1000):
                with self.subTest(aad=len(aad), length=length):
                    plaintext = (bytes(range(256)) * 4)[:length]
                    blob = GCM(self.key, self.nonce).encrypt(plaintext, aad)
                    self.assertEqual(GCM(self.key).decrypt(blob, aad), plaintext)

    def test_wrong_aad(self):  # TEST-3
        with self.assertRaises(AuthenticationError):
            GCM(self.key, self.nonce).decrypt(self.blob, b"wrong aad")

    def test_ciphertext_tamper(self):  # TEST-4
        tampered = bytearray(self.blob)
        tampered[12] ^= 1  # первый байт шифртекста
        with self.assertRaises(AuthenticationError):
            GCM(self.key).decrypt(bytes(tampered), self.aad)

    def test_tag_tamper(self):  # TEST-4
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

    def test_nonce_unique(self):  # TEST-5
        gcm = GCM(self.key)  # один объект: каждый encrypt() обязан взять новый nonce
        nonces = {gcm.encrypt(b"")[:12] for _ in range(1000)}
        self.assertEqual(len(nonces), 1000)

    def test_large_aad_in_chunks(self):  # TEST-7
        def aad_chunks():
            for _ in range(128):  # 1 МБ, но в память целиком не собирается
                yield b"\x5a" * 8192

        tracemalloc.start()
        blob = GCM(self.key, self.nonce).encrypt(b"payload", aad_chunks())
        _, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        self.assertLess(peak, 2 * 1024 * 1024)
        self.assertEqual(GCM(self.key, self.nonce).decrypt(blob, aad_chunks()), b"payload")


class TestGCMCLI(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.plain = self.path("plain.bin")
        with open(self.plain, "wb") as f:
            f.write(PLAINTEXT)

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def path(self, name):
        return os.path.join(self.tmp, name)

    def read(self, name):
        with open(self.path(name), "rb") as f:
            return f.read()

    def encrypt(self, *extra, output="c.bin"):
        return run_cli("--mode", "gcm", "--encrypt", "--key", KEY,
                       "--input", self.plain, "--output", self.path(output), *extra)

    def decrypt(self, input_name="c.bin", output_name="d.bin", *extra):
        return run_cli("--mode", "gcm", "--decrypt", "--key", KEY,
                       "--input", self.path(input_name), "--output", self.path(output_name), *extra)

    def test_round_trip_with_aad(self):  # TEST-2
        r = self.encrypt("--aad", "aabbccddeeff")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(len(self.read("c.bin")), 12 + len(PLAINTEXT) + 16)  # IO-1
        r = self.decrypt("c.bin", "d.bin", "--aad", "aabbccddeeff")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.read("d.bin"), PLAINTEXT)

    def test_round_trip_empty_aad(self):  # TEST-6
        self.assertEqual(self.encrypt().returncode, 0)
        self.assertEqual(self.decrypt().returncode, 0)
        self.assertEqual(self.read("d.bin"), PLAINTEXT)

    def test_explicit_nonce(self):  # CLI-4
        self.assertEqual(self.encrypt("--aad", "beef").returncode, 0)
        nonce = self.read("c.bin")[:12]
        with open(self.path("body.bin"), "wb") as f:
            f.write(self.read("c.bin")[12:])
        r = self.decrypt("body.bin", "d.bin", "--iv", nonce.hex(), "--aad", "beef")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.read("d.bin"), PLAINTEXT)

    def test_nonce_is_random(self):  # TEST-5
        self.encrypt(output="c1.bin")
        self.encrypt(output="c2.bin")
        self.assertNotEqual(self.read("c1.bin")[:12], self.read("c2.bin")[:12])

    def test_wrong_aad_no_output(self):  # TEST-3, IO-3
        self.assertEqual(self.encrypt("--aad", "aabb").returncode, 0)
        r = self.decrypt("c.bin", "should_fail.bin", "--aad", "ccdd")
        self.assertEqual(r.returncode, 1)
        self.assertIn("Аутентификация не пройдена", r.stderr)
        self.assertFalse(os.path.exists(self.path("should_fail.bin")))
        self.assertEqual(r.stdout.count("Расшифрование"), 0)

    def test_ciphertext_tamper_no_output(self):  # TEST-4
        self.encrypt("--aad", "aabb")
        data = bytearray(self.read("c.bin"))
        data[12] ^= 1
        with open(self.path("c.bin"), "wb") as f:
            f.write(data)
        r = self.decrypt("c.bin", "should_fail.bin", "--aad", "aabb")
        self.assertEqual(r.returncode, 1)
        self.assertFalse(os.path.exists(self.path("should_fail.bin")))

    def test_tag_tamper_no_output(self):  # TEST-4
        self.encrypt()
        data = bytearray(self.read("c.bin"))
        data[-1] ^= 1
        with open(self.path("c.bin"), "wb") as f:
            f.write(data)
        r = self.decrypt("c.bin", "should_fail.bin")
        self.assertEqual(r.returncode, 1)
        self.assertFalse(os.path.exists(self.path("should_fail.bin")))

    def test_short_file(self):  # IO-2
        with open(self.path("short.bin"), "wb") as f:
            f.write(b"12345")
        r = self.decrypt("short.bin", "d.bin")
        self.assertEqual(r.returncode, 1)
        self.assertIn("слишком короткий", r.stderr)
        self.assertFalse(os.path.exists(self.path("d.bin")))

    def test_aad_rejected_for_other_modes(self):
        r = run_cli("--mode", "cbc", "--encrypt", "--key", KEY, "--aad", "aabb",
                    "--input", self.plain, "--output", self.path("c.bin"))
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("--aad", r.stderr)
        self.assertFalse(os.path.exists(self.path("c.bin")))

    def test_iv_rejected_on_gcm_encrypt(self):  # CLI-3
        r = self.encrypt("--iv", "00" * 12)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("--iv", r.stderr)
        self.assertFalse(os.path.exists(self.path("c.bin")))

    def test_wrong_nonce_length(self):
        self.encrypt()
        r = self.decrypt("c.bin", "d.bin", "--iv", "00" * 16)
        self.assertEqual(r.returncode, 1)
        self.assertIn("Nonce", r.stderr)

    def test_invalid_aad_hex(self):
        r = self.encrypt("--aad", "zz")
        self.assertEqual(r.returncode, 1)
        self.assertIn("AAD", r.stderr)

    def test_key_generation(self):
        r = run_cli("--mode", "gcm", "--encrypt", "--input", self.plain, "--output", self.path("c.bin"))
        self.assertEqual(r.returncode, 0, r.stderr)
        key = [line for line in r.stdout.splitlines() if line.startswith("[INFO] Generated random key: ")][0].split(": ")[1]
        r = run_cli("--mode", "gcm", "--decrypt", "--key", key,
                    "--input", self.path("c.bin"), "--output", self.path("d.bin"))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.read("d.bin"), PLAINTEXT)


if __name__ == "__main__":
    unittest.main()
