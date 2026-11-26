import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

from src.csprng import generate_random_bytes

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def run_derive(*args):
    return subprocess.run(
        [sys.executable, "-m", "src.cli_parser", "derive", *args],
        cwd=PROJECT_ROOT, capture_output=True, text=True,
    )


class TestDeriveCLI(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def path(self, name):
        return os.path.join(self.tmp, name)

    def test_output_format(self):  # cli-3
        r = run_derive("--password", "password", "--salt", "73616c74",
                       "--iterations", "1", "--length", "20")
        self.assertEqual(r.returncode, 0, r.stderr)
        key_hex, salt_hex = r.stdout.strip().split("  ")
        self.assertEqual(len(key_hex), 40)
        self.assertEqual(salt_hex, "73616c74")
        self.assertEqual(
            key_hex,
            hashlib.pbkdf2_hmac("sha256", b"password", b"salt", 1, 20).hex(),
        )

    def test_generated_salt(self):  # test-7
        r = run_derive("--password", "password", "--iterations", "1", "--length", "16")
        self.assertEqual(r.returncode, 0, r.stderr)
        key_hex, salt_hex = r.stdout.strip().split("  ")
        self.assertEqual(len(key_hex), 32)
        self.assertEqual(len(salt_hex), 32)  # 16 байт
        self.assertEqual(
            key_hex,
            hashlib.pbkdf2_hmac("sha256", b"password", bytes.fromhex(salt_hex), 1, 16).hex(),
        )

    def test_generated_salts_are_unique(self):  # test-7
        salts = {generate_random_bytes(16) for _ in range(1000)}
        self.assertEqual(len(salts), 1000)

    def test_output_file_contains_raw_key(self):  # cli-4, IO-3
        output = self.path("app.key")
        r = run_derive("--password", "app_key", "--salt", "00112233445566778899aabbccddeeff",
                       "--iterations", "10", "--length", "32", "--output", output)
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(output, "rb") as f:
            raw = f.read()
        self.assertEqual(len(raw), 32)
        self.assertNotIn(b"00112233445566778899aabbccddeeff", raw)
        self.assertEqual(raw.hex(), r.stdout.split("  ")[0])

    def test_algorithm_and_warning(self):
        r = run_derive("--password", "p", "--salt", "00", "--iterations", "2",
                       "--length", "16", "--algorithm", "pbkdf2")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("[WARNING]", r.stderr)

    def test_invalid_arguments(self):
        cases = [
            ("--password", "p", "--salt", "zz", "--iterations", "1", "--length", "16"),
            ("--password", "p", "--salt", "00", "--iterations", "0", "--length", "16"),
            ("--password", "p", "--salt", "00", "--iterations", "1", "--length", "0"),
            ("--password", "p", "--salt", "00", "--iterations", "1", "--length", "16",
             "--algorithm", "scrypt"),
        ]
        for args in cases:
            with self.subTest(args=args):
                r = run_derive(*args)
                self.assertNotEqual(r.returncode, 0)
                self.assertEqual(r.stdout, "")


if __name__ == "__main__":
    unittest.main()
