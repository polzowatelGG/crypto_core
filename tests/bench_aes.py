# замер пропускной способности AES-128 (TEST-5 спринта 8).
#
# запуск:
# python3 -m tests.bench_aes
# python3 -m tests.bench_aes 1048576

import sys
import time

from src.csprng import generate_random_bytes
from src.modes.cbc import decrypt_cbc, encrypt_cbc
from src.modes.cfb import decrypt_cfb, encrypt_cfb
from src.modes.ctr import decrypt_ctr, encrypt_ctr
from src.modes.ecb import decrypt_ecb, encrypt_ecb
from src.modes.gcm import decrypt_gcm, encrypt_gcm
from src.modes.ofb import decrypt_ofb, encrypt_ofb


def timed(fn, *args) -> tuple[float, object]:
    start = time.perf_counter()
    result = fn(*args)
    return time.perf_counter() - start, result


def main(argv: list[str]) -> None:
    size = int(argv[0]) if argv else 1024 * 1024
    key = generate_random_bytes(16)
    iv = generate_random_bytes(16)
    nonce = generate_random_bytes(12)
    plaintext = generate_random_bytes(size)

    print(f"Размер: {size} байт\n")
    print("| Режим | Шифрование, с | МБ/с | Расшифрование, с | МБ/с |")
    print("| --- | ---: | ---: | ---: | ---: |")

    result = {}
    for mode, enc, dec in (
        ("ecb", encrypt_ecb, decrypt_ecb),
        ("cbc", encrypt_cbc, decrypt_cbc),
        ("cfb", encrypt_cfb, decrypt_cfb),
        ("ofb", encrypt_ofb, decrypt_ofb),
        ("ctr", encrypt_ctr, decrypt_ctr),
    ):
        if mode == "ecb":
            enc_time, ciphertext = timed(enc, plaintext, key)
            dec_time, restored = timed(dec, ciphertext, key)
        else:
            enc_time, ciphertext = timed(enc, plaintext, key, iv)
            dec_time, restored = timed(dec, ciphertext, key, iv)
        assert restored == plaintext
        result[mode] = (enc_time, dec_time)

    enc_time, blob = timed(encrypt_gcm, plaintext, key, b"", nonce)
    dec_time, restored = timed(decrypt_gcm, blob, key, b"")
    assert restored == plaintext
    result["gcm"] = (enc_time, dec_time)

    mb = size / (1024 * 1024)
    for mode, (enc_time, dec_time) in result.items():
        print(f"| {mode} | {enc_time:.3f} | {mb / enc_time:.2f} | "
              f"{dec_time:.3f} | {mb / dec_time:.2f} |")


if __name__ == "__main__":
    main(sys.argv[1:])
