# Changelog

Все заметные изменения проекта CryptoCore. Формат — версия, дата, изменения.

## [1.0.0] — 2026-11-26

Финальная версия по спринту 8.

- Добавлены `docs/API.md`, `docs/USERGUIDE.md`, `docs/DEVELOPMENT.md`,
  `docs/examples/`.
- Тесты разделены на `tests/unit`, `tests/integration`, `tests/vectors`;
  добавлен `tests/run_tests.py`.
- Добавлены KAT для AES-128 ECB (NIST SP 800-38A).
- Добавлены `tests/bench_aes.py` и опциональный тест AES на файле > 1 ГБ.
- Добавлены `CHANGELOG.md`, `CONTRIBUTING.md`, `SECURITY.md`.
- Зависимости зафиксированы: `pycryptodome==3.23.0`.
- Добавлены `#`-комментарии к публичному API.
- Покрытие тестами — 94%, 153 теста (2 тяжёлых теста пропускаются по умолчанию).

## [0.7.0] — 2026-11-26

Спринт 7 — KDF.

- `src/kdf/pbkdf2.py`: PBKDF2-HMAC-SHA256 по RFC 2898.
- `src/kdf/hkdf.py`: `derive_key(master_key, context, length)`.
- CLI: `cryptocore derive`, `--salt`, `--iterations`, `--length`,
  `--algorithm pbkdf2`, `--output`.
- `SHA256.copy()` для ускорения PBKDF2.
- Тесты KDF, бенчмарк 10k/100k/1M.
- Документация KDF и предупреждения о безопасности.

## [0.6.0] — 2026-11-24

Спринт 6 — AEAD.

- `src/modes/gcm.py`: GCM по NIST SP 800-38D, GHASH, GF(2^128), AAD.
- `src/aead/etm.py`: Encrypt-then-MAC (CTR + HMAC-SHA256, разные ключи).
- CLI: `--mode gcm`, `--aad`; nonce 12 байт; проверка тега до расшифрования.
- Тесты GCM/EtM: NIST-векторы, подмена AAD/шифртекста/тега, 1000 nonce.

## [0.5.0] — 2026-11-08

Спринт 5 — MAC.

- `src/mac/hmac.py`: HMAC по RFC 2104.
- `src/mac/cmac.py`: AES-128-CMAC по NIST SP 800-38B.
- CLI: `dgst --hmac`, `--cmac`, `--key`, `--verify`.
- Векторы RFC 4231 и NIST SP 800-38B, constant-time сравнение MAC.

## [0.4.0] — 2026-10-19

Спринт 4 — хеширование.

- `src/hash/`: SHA-256 (FIPS 180-4), SHA3-256 (FIPS 202), BLAKE3.
- CLI: `cryptocore dgst` с `--algorithm`, `--input`, `--output`.
- Потоковое чтение файлов, NIST-векторы, тест 1 ГБ, бенчмарк хешей.

## [0.3.0] — 2026-10-01

Спринт 3 — CSPRNG.

- `src/csprng.py`: `generate_random_bytes` на `os.urandom`.
- Генерация ключа при шифровании без `--key`, вывод в stdout.
- NIST STS: 15/15 тестов, 186/188 подтестов.

## [0.2.0] — 2026-10-01

Спринт 2 — режимы и IV.

- CBC, CFB, OFB, CTR; IV из CSPRNG, формат `<IV><шифртекст>`.
- Совместимость с OpenSSL в обе стороны.

## [0.1.0] — 2026-10-01

Спринт 1 — каркас.

- CLI `cryptocore`, AES-128 ECB, PKCS#7, файловый ввод-вывод.
- `setup.py`, `requirements.txt`, базовые тесты.
