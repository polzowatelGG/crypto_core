import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
KEY = "2b7e151628aed2a6abf7158809cf4f3c"
ONE_GB = 1024 ** 3
EXTRA = 1024 ** 2


def run_cli(*args):
    return subprocess.run(
        [sys.executable, "-m", "src.cli_parser", "--algorithm", "aes", *args],
        cwd=PROJECT_ROOT, capture_output=True, text=True,
    )


def file_sha256(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(8192):
            digest.update(chunk)
    return digest.hexdigest()


@unittest.skipUnless(os.environ.get("CRYPTOCORE_LARGE_TEST") == "1",
                     "задайте CRYPTOCORE_LARGE_TEST=1 (долго и требует > 2 ГБ памяти)")
class TestLargeFileAES(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.plain = os.path.join(self.tmp, "plain.bin")
        with open(self.plain, "wb") as f:
            remaining = ONE_GB + EXTRA
            while remaining:
                chunk = os.urandom(min(1024 * 1024, remaining))
                f.write(chunk)
                remaining -= len(chunk)

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def test_cbc_encrypt_decrypt_1gb(self):  # test-7
        source_hash = file_sha256(self.plain)
        ciphertext = os.path.join(self.tmp, "cipher.bin")
        decrypted = os.path.join(self.tmp, "decrypted.bin")
        r = run_cli("--mode", "cbc", "--encrypt", "--key", KEY,
                    "--input", self.plain, "--output", ciphertext)
        self.assertEqual(r.returncode, 0, r.stderr)
        r = run_cli("--mode", "cbc", "--decrypt", "--key", KEY,
                    "--input", ciphertext, "--output", decrypted)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(file_sha256(decrypted), source_hash)


if __name__ == "__main__":
    unittest.main()
