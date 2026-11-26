import hashlib
import hmac as stdlib_hmac
import tracemalloc
import unittest

from src.mac import CMAC, HMAC

KEY = "00112233445566778899aabbccddeeff"



class TestHMACVectors(unittest.TestCase):
    # rfc 4231, раздел 4.2, тестовые случаи 1-4
    CASES = [
        (b"\x0b" * 20, b"Hi There",
         "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"),
        (b"Jefe", b"what do ya want for nothing?",
         "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"),
        (b"\xaa" * 20, b"\xdd" * 50,
         "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"),
        (bytes(range(1, 26)), b"\xcd" * 50,
         "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b"),
    ]

    def test_rfc_4231_cases_1_4(self):  # test-1
        for i, (key, message, expected) in enumerate(self.CASES, 1):
            with self.subTest(case=i):
                self.assertEqual(HMAC(key).compute(message), expected)

    def test_streaming_equals_one_shot(self):  # mac-5
        key, message, expected = self.CASES[1]
        mac = HMAC(key)
        for i in range(0, len(message), 3):
            mac.update(message[i:i + 3])
        self.assertEqual(mac.hexdigest(), expected)

    def test_key_sizes(self):  # test-5, MAC-2, MAC-4
        for length in (1, 16, 63, 64, 65, 100):
            with self.subTest(key_length=length):
                key = bytes(range(length))
                expected = stdlib_hmac.new(key, b"data", hashlib.sha256).hexdigest()
                self.assertEqual(HMAC(key).compute(b"data"), expected)

    def test_empty_message(self):  # test-6
        key = bytes.fromhex(KEY)
        self.assertEqual(HMAC(key).compute(b""), stdlib_hmac.new(key, b"", hashlib.sha256).hexdigest())

    def test_constant_memory(self):  # test-7: сообщение подаётся кусками
        chunk = b"x" * 4096
        mac = HMAC(bytes.fromhex(KEY))
        tracemalloc.start()
        for _ in range(256):  # 1 МБ, но в памяти только один кусок
            mac.update(chunk)
        _, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        self.assertLess(peak, 2 * 1024 * 1024)
        expected = stdlib_hmac.new(bytes.fromhex(KEY), chunk * 256, hashlib.sha256).hexdigest()
        self.assertEqual(mac.hexdigest(), expected)


class TestCMACVectors(unittest.TestCase):
    # nist SP 800-38B, примеры 1-4 (ключ 2b7e1516...)
    KEY = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
    CASES = [
        ("", "bb1d6929e95937287fa37d129b756746"),
        ("6bc1bee22e409f96e93d7e117393172a", "070a16b46b4d4144f79bdd9dd04a287c"),
        ("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411",
         "dfa66747de9ae63030ca32611497c827"),
        ("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411"
         "e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710",
         "51f0bebf7e3b9d92fc49741779363cfe"),
    ]

    def test_nist_vectors(self):  # test-8 (бонус)
        for i, (message, expected) in enumerate(self.CASES, 1):
            with self.subTest(case=i):
                self.assertEqual(CMAC(self.KEY).compute(bytes.fromhex(message)), expected)

    def test_streaming(self):
        message = bytes.fromhex(self.CASES[3][0])
        cmac = CMAC(self.KEY)
        for i in range(0, len(message), 7):
            cmac.update(message[i:i + 7])
        self.assertEqual(cmac.hexdigest(), self.CASES[3][1])


if __name__ == "__main__":
    unittest.main()
