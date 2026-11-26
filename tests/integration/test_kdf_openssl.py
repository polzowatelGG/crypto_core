import shutil
import subprocess
import unittest

from src.kdf import pbkdf2_hmac_sha256


@unittest.skipIf(shutil.which("openssl") is None, "openssl не установлен")
class TestOpenSSLCompatibility(unittest.TestCase):
    def test_matches_openssl(self):  # test-4
        salt_hex = "1234567890abcdef"
        r = subprocess.run(
            ["openssl", "kdf", "-keylen", "32",
             "-kdfopt", "pass:test", "-kdfopt", f"hexsalt:{salt_hex}",
             "-kdfopt", "iter:1000", "-kdfopt", "digest:SHA256", "PBKDF2"],
            capture_output=True, text=True,
        )
        self.assertEqual(r.returncode, 0, r.stderr)
        openssl_key = bytes.fromhex(r.stdout.strip().replace(":", ""))
        ours = pbkdf2_hmac_sha256(b"test", bytes.fromhex(salt_hex), 1000, 32)
        self.assertEqual(ours, openssl_key)


if __name__ == "__main__":
    unittest.main()
