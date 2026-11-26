# замер PBKDF2-HMAC-SHA256 (TEST-8 спринта 7).
#
# запуск:
# python3 -m tests.bench_kdf
# python3 -m tests.bench_kdf 10000 100000

import sys
import time

from src.kdf import pbkdf2_hmac_sha256

DEFAULT_ITERATIONS = [10_000, 100_000, 1_000_000]


def main(argv: list[str]) -> None:
    iterations = [int(value) for value in argv] if argv else DEFAULT_ITERATIONS
    password, salt = b"password", b"salt"
    print("| Итераций | Время, с | Итераций/с |")
    print("| ---: | ---: | ---: |")
    for count in iterations:
        started = time.perf_counter()
        pbkdf2_hmac_sha256(password, salt, count, 32)
        elapsed = time.perf_counter() - started
        print(f"| {count:,} | {elapsed:.3f} | {count / elapsed:,.0f} |".replace(",", " "))


if __name__ == "__main__":
    main(sys.argv[1:])
