import hashlib
import unittest

from src.csprng import generate_random_bytes
from src.kdf import derive_key, pbkdf2_hmac_sha256



class TestPBKDF2Vectors(unittest.TestCase):
    # rfc 7914, раздел 11: PBKDF2-HMAC-SHA-256
    RFC7914 = [
        (b"passwd", b"salt", 1, 64,
         "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc"
         "49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783"),
    ]

    # распространённые SHA-256-векторы (password/salt); сверены с hashlib и OpenSSL
    PASSWORD_SALT = [
        (b"password", b"salt", 1, 32,
         "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"),
        (b"password", b"salt", 2, 32,
         "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43"),
        (b"password", b"salt", 4096, 32,
         "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a"),
    ]

    def test_known_vectors(self):  # test-1
        for password, salt, iterations, dklen, expected in self.RFC7914 + self.PASSWORD_SALT:
            with self.subTest(iterations=iterations, dklen=dklen):
                self.assertEqual(
                    pbkdf2_hmac_sha256(password, salt, iterations, dklen).hex(), expected
                )

    def test_matches_hashlib(self):  # test-1, TEST-3
        for dklen in (1, 16, 20, 31, 32, 33, 64, 100):
            for iterations in (1, 2, 17):
                with self.subTest(dklen=dklen, iterations=iterations):
                    expected = hashlib.pbkdf2_hmac(
                        "sha256", b"password", b"salt", iterations, dklen
                    )
                    self.assertEqual(
                        pbkdf2_hmac_sha256(b"password", b"salt", iterations, dklen), expected
                    )

    def test_arbitrary_password_and_salt(self):  # kdf-3
        cases = [
            (b"", b""),
            (b"p" * 100, b"s" * 100),
            ("пароль".encode(), bytes(range(64))),
            (b"\x00\xff" * 50, b"\x00\xff" * 50),
        ]
        for password, salt in cases:
            with self.subTest(password_length=len(password), salt_length=len(salt)):
                expected = hashlib.pbkdf2_hmac("sha256", password, salt, 3, 32)
                self.assertEqual(pbkdf2_hmac_sha256(password, salt, 3, 32), expected)

    def test_deterministic(self):  # test-2
        first = pbkdf2_hmac_sha256(b"password", b"salt", 1000, 32)
        second = pbkdf2_hmac_sha256(b"password", b"salt", 1000, 32)
        self.assertEqual(first, second)

    def test_lengths_1_to_100(self):  # test-3
        for dklen in range(1, 101):
            with self.subTest(dklen=dklen):
                result = pbkdf2_hmac_sha256(b"password", b"salt", 2, dklen)
                self.assertEqual(len(result), dklen)

    def test_invalid_arguments(self):
        for iterations in (0, -1, True, 1.5):
            with self.subTest(iterations=iterations):
                with self.assertRaises(ValueError):
                    pbkdf2_hmac_sha256(b"p", b"s", iterations, 32)
        for dklen in (-1, True, 1.5):
            with self.subTest(dklen=dklen):
                with self.assertRaises(ValueError):
                    pbkdf2_hmac_sha256(b"p", b"s", 1, dklen)
        with self.assertRaises(TypeError):
            pbkdf2_hmac_sha256(123, b"s", 1, 32)
        with self.assertRaises(TypeError):
            pbkdf2_hmac_sha256(b"p", 123, 1, 32)


class TestKeyHierarchy(unittest.TestCase):
    MASTER = b"0" * 32

    def test_deterministic(self):  # test-5
        first = derive_key(self.MASTER, "encryption", 32)
        second = derive_key(self.MASTER, "encryption", 32)
        self.assertEqual(first, second)

    def test_context_separation(self):  # test-6
        keys = {
            derive_key(self.MASTER, context, 32)
            for context in ("encryption", "authentication", "signing", "backup")
        }
        self.assertEqual(len(keys), 4)

    def test_lengths(self):  # kdf-5
        for length in (1, 16, 31, 32, 33, 64, 100):
            with self.subTest(length=length):
                self.assertEqual(len(derive_key(self.MASTER, "encryption", length)), length)

    def test_different_master_keys(self):
        self.assertNotEqual(
            derive_key(b"a" * 32, "encryption", 32),
            derive_key(b"b" * 32, "encryption", 32),
        )

    def test_invalid_arguments(self):
        with self.assertRaises(ValueError):
            derive_key(b"", "encryption", 32)
        with self.assertRaises(ValueError):
            derive_key(self.MASTER, "", 32)
        with self.assertRaises(ValueError):
            derive_key(self.MASTER, "encryption", -1)
        with self.assertRaises(TypeError):
            derive_key("not bytes", "encryption", 32)
        with self.assertRaises(TypeError):
            derive_key(self.MASTER, b"bytes context", 32)


if __name__ == "__main__":
    unittest.main()
