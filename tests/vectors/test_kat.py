import unittest

from src.modes.common import get_block_cipher
from src.modes.ecb import encrypt_ecb

# nist SP 800-38A, Appendix F.1.1, AES-128 ECB, первый блок
KEY = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
PLAINTEXT = bytes.fromhex("6bc1bee22e409f96e93d7e117393172a")
CIPHERTEXT = bytes.fromhex("3ad77bb40d7a3660a89ecaf32466ef97")


class TestAESKnownAnswer(unittest.TestCase):
    def test_ecb_block_nist_sp_800_38a(self):  # test-2
        self.assertEqual(get_block_cipher(KEY).encrypt(PLAINTEXT), CIPHERTEXT)

    def test_ecb_mode_starts_with_nist_block(self):
        # encrypt_ecb добавляет PKCS#7, поэтому первый блок должен совпасть с NIST
        self.assertEqual(encrypt_ecb(PLAINTEXT, KEY)[:16], CIPHERTEXT)


if __name__ == "__main__":
    unittest.main()
