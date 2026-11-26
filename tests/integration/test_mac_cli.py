import hashlib
import hmac as stdlib_hmac
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
KEY = "00112233445566778899aabbccddeeff"


def run_dgst(*args):
    return subprocess.run(
        [sys.executable, "-m", "src.cli_parser", "dgst", *args],
        cwd=PROJECT_ROOT, capture_output=True, text=True,
    )


class TestMACCLI(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.file = self.path("message.bin")
        with open(self.file, "wb") as f:
            f.write(b"CryptoCore MAC test message.\n\x00\x01\xff" * 7)

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def path(self, name):
        return os.path.join(self.tmp, name)

    def hmac(self, *extra):
        return run_dgst("--algorithm", "sha256", "--hmac", "--key", KEY, "--input", self.file, *extra)

    def test_output_format(self):  # cli-3
        r = self.hmac()
        self.assertEqual(r.returncode, 0, r.stderr)
        value, path = r.stdout.rstrip("\n").split("  ")
        self.assertEqual(len(value), 64)
        self.assertEqual(path, self.file)

    def test_verify_success(self):  # test-2
        mac_file = self.path("message.hmac")
        self.assertEqual(self.hmac("--output", mac_file).returncode, 0)
        r = self.hmac("--verify", mac_file)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("[OK] HMAC verification successful", r.stdout)

    def test_verify_detects_file_tamper(self):  # test-3
        mac_file = self.path("message.hmac")
        self.assertEqual(self.hmac("--output", mac_file).returncode, 0)
        with open(self.file, "r+b") as f:
            data = f.read()
            f.seek(0)
            f.write(bytes([data[0] ^ 1]) + data[1:])
        r = self.hmac("--verify", mac_file)
        self.assertEqual(r.returncode, 1)
        self.assertIn("[ERROR] HMAC verification failed", r.stderr)

    def test_verify_detects_wrong_key(self):  # test-4
        mac_file = self.path("message.hmac")
        self.assertEqual(self.hmac("--output", mac_file).returncode, 0)
        r = run_dgst("--algorithm", "sha256", "--hmac", "--key", "ff" * 16,
                     "--input", self.file, "--verify", mac_file)
        self.assertEqual(r.returncode, 1)
        self.assertIn("[ERROR] HMAC verification failed", r.stderr)

    def test_verify_accepts_bare_value_and_spaces(self):  # io-2
        value = self.hmac().stdout.split()[0]
        mac_file = self.path("bare.hmac")
        with open(mac_file, "w") as f:
            f.write(f"  {value}   some-file-name\n")
        self.assertEqual(self.hmac("--verify", mac_file).returncode, 0)

    def test_empty_file(self):  # test-6
        empty = self.path("empty.bin")
        open(empty, "wb").close()
        r = run_dgst("--hmac", "--key", KEY, "--input", empty)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(
            r.stdout.split()[0],
            stdlib_hmac.new(bytes.fromhex(KEY), b"", hashlib.sha256).hexdigest(),
        )

    def test_cmac_cli(self):  # cli-5
        r = run_dgst("--cmac", "--key", "2b7e151628aed2a6abf7158809cf4f3c", "--input", self.file)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(len(r.stdout.split()[0]), 32)

    def test_encryption_arguments_rejected(self):  # cli-3 спринта 4
        r = run_dgst("--hmac", "--key", KEY, "--input", self.file, "--mode", "cbc")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("--mode", r.stderr)
        self.assertEqual(r.stdout, "")


if __name__ == "__main__":
    unittest.main()
