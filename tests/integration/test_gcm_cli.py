import os
import shutil
import subprocess
import sys
import tempfile
import unittest

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
KEY = "2b7e151628aed2a6abf7158809cf4f3c"
PLAINTEXT = b"CryptoCore sprint 6: GCM + AAD.\n\x00\x01\xff" * 3


def run_cli(*args):
    return subprocess.run(
        [sys.executable, "-m", "src.cli_parser", "--algorithm", "aes", *args],
        cwd=PROJECT_ROOT, capture_output=True, text=True,
    )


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

    def test_round_trip_with_aad(self):  # test-2
        r = self.encrypt("--aad", "aabbccddeeff")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(len(self.read("c.bin")), 12 + len(PLAINTEXT) + 16)  # io-1
        r = self.decrypt("c.bin", "d.bin", "--aad", "aabbccddeeff")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.read("d.bin"), PLAINTEXT)

    def test_round_trip_empty_aad(self):  # test-6
        self.assertEqual(self.encrypt().returncode, 0)
        self.assertEqual(self.decrypt().returncode, 0)
        self.assertEqual(self.read("d.bin"), PLAINTEXT)

    def test_explicit_nonce(self):  # cli-4
        self.assertEqual(self.encrypt("--aad", "beef").returncode, 0)
        nonce = self.read("c.bin")[:12]
        with open(self.path("body.bin"), "wb") as f:
            f.write(self.read("c.bin")[12:])
        r = self.decrypt("body.bin", "d.bin", "--iv", nonce.hex(), "--aad", "beef")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.read("d.bin"), PLAINTEXT)

    def test_nonce_is_random(self):  # test-5
        self.encrypt(output="c1.bin")
        self.encrypt(output="c2.bin")
        self.assertNotEqual(self.read("c1.bin")[:12], self.read("c2.bin")[:12])

    def test_wrong_aad_no_output(self):  # test-3, IO-3
        self.assertEqual(self.encrypt("--aad", "aabb").returncode, 0)
        r = self.decrypt("c.bin", "should_fail.bin", "--aad", "ccdd")
        self.assertEqual(r.returncode, 1)
        self.assertIn("Аутентификация не пройдена", r.stderr)
        self.assertFalse(os.path.exists(self.path("should_fail.bin")))
        self.assertEqual(r.stdout.count("Расшифрование"), 0)

    def test_ciphertext_tamper_no_output(self):  # test-4
        self.encrypt("--aad", "aabb")
        data = bytearray(self.read("c.bin"))
        data[12] ^= 1
        with open(self.path("c.bin"), "wb") as f:
            f.write(data)
        r = self.decrypt("c.bin", "should_fail.bin", "--aad", "aabb")
        self.assertEqual(r.returncode, 1)
        self.assertFalse(os.path.exists(self.path("should_fail.bin")))

    def test_tag_tamper_no_output(self):  # test-4
        self.encrypt()
        data = bytearray(self.read("c.bin"))
        data[-1] ^= 1
        with open(self.path("c.bin"), "wb") as f:
            f.write(data)
        r = self.decrypt("c.bin", "should_fail.bin")
        self.assertEqual(r.returncode, 1)
        self.assertFalse(os.path.exists(self.path("should_fail.bin")))

    def test_short_file(self):  # io-2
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

    def test_iv_rejected_on_gcm_encrypt(self):  # cli-3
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
