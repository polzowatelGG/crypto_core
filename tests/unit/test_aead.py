import os
import unittest
from unittest.mock import patch

from src.aead import AuthenticationError, decrypt_then_mac, derive_keys, encrypt_then_mac
from src.aead.etm import NONCE_SIZE, TAG_SIZE

MASTER = bytes.fromhex("00112233445566778899aabbccddeeff"
                       "ffeeddccbbaa99887766554433221100")


class TestEncryptThenMAC(unittest.TestCase):
    def test_round_trip(self):  # test-2, TEST-9
        for aad in (b"", b"x", b"associated data" * 7):
            for length in (0, 1, 15, 16, 17, 1000):
                with self.subTest(aad=len(aad), length=length):
                    plaintext = (bytes(range(256)) * 4)[:length]
                    blob = encrypt_then_mac(plaintext, MASTER, aad)
                    self.assertEqual(len(blob), NONCE_SIZE + length + TAG_SIZE)
                    self.assertEqual(decrypt_then_mac(blob, MASTER, aad), plaintext)

    def test_keys_are_separate(self):
        key_enc, key_mac = derive_keys(MASTER)
        self.assertEqual(len(key_enc), 16)
        self.assertEqual(len(key_mac), 32)
        self.assertNotEqual(key_enc, key_mac)

    def test_nonce_is_random(self):
        first = encrypt_then_mac(b"data", MASTER)[:NONCE_SIZE]
        second = encrypt_then_mac(b"data", MASTER)[:NONCE_SIZE]
        self.assertNotEqual(first, second)

    def test_wrong_aad(self):  # test-3
        blob = encrypt_then_mac(b"secret", MASTER, b"right")
        with self.assertRaises(AuthenticationError):
            decrypt_then_mac(blob, MASTER, b"wrong")

    def test_ciphertext_tamper(self):  # test-4
        blob = bytearray(encrypt_then_mac(b"secret message", MASTER, b"aad"))
        blob[NONCE_SIZE] ^= 1
        with self.assertRaises(AuthenticationError):
            decrypt_then_mac(bytes(blob), MASTER, b"aad")

    def test_tag_tamper(self):  # test-4
        blob = bytearray(encrypt_then_mac(b"secret message", MASTER, b"aad"))
        blob[-1] ^= 1
        with self.assertRaises(AuthenticationError):
            decrypt_then_mac(bytes(blob), MASTER, b"aad")

    def test_wrong_master_key(self):
        blob = encrypt_then_mac(b"secret", MASTER)
        with self.assertRaises(AuthenticationError):
            decrypt_then_mac(blob, os.urandom(32))

    def test_tag_checked_before_decryption(self):  # aead-6 для составной схемы
        blob = bytearray(encrypt_then_mac(b"secret", MASTER, b"aad"))
        blob[-1] ^= 1
        with patch("src.aead.etm.decrypt_ctr") as decrypt:
            with self.assertRaises(AuthenticationError):
                decrypt_then_mac(bytes(blob), MASTER, b"aad")
            decrypt.assert_not_called()

    def test_short_data(self):
        with self.assertRaises(ValueError):
            decrypt_then_mac(b"too short", MASTER)

    def test_input_validation(self):
        with self.assertRaises(ValueError):
            derive_keys(b"")
        with self.assertRaises(TypeError):
            derive_keys("not bytes")
        with self.assertRaises(TypeError):
            encrypt_then_mac(b"data", MASTER, "aad")
        with self.assertRaises(TypeError):
            decrypt_then_mac(b"data", MASTER, "aad")


if __name__ == "__main__":
    unittest.main()
