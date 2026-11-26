# CryptoCore API

Версия: **1.0.0**. Пакет распространяется как `cryptocore`, исходные модули в
репозитории находятся в пакете `src`. Все криптографические примитивы AES,
SHA-256, SHA3-256, BLAKE3, HMAC, PBKDF2 и GCM реализованы в проекте; из
`pycryptodome` берётся только AES-блочный примитив.

## Граф зависимостей

```text
csprng ──────────────┐
modes.common ────────┼──> modes (ecb/cbc/cfb/ofb/ctr/gcm)
hash ────────────────┼──> mac (hmac/cmac)
hash, mac, modes ────┴──> kdf (pbkdf2/hkdf)
modes.ctr, mac ─────────> aead (Encrypt-then-MAC)
aead.errors ────────────> modes.gcm
file_io, csprng, modes, mac, kdf, hash ─> cli_parser
```

`src.cli_parser` — точка входа CLI, не является библиотечным API. Команды CLI
описаны в [`USERGUIDE.md`](USERGUIDE.md).

Соответствие модулей из ТЗ и фактических модулей:

| Модуль из ТЗ | Фактический модуль |
| --- | --- |
| `cryptocore.aes` | `src.modes.common` (`get_block_cipher`) |
| `cryptocore.modes` | `src.modes.*` |
| `cryptocore.hash` | `src.hash.*` |
| `cryptocore.mac` | `src.mac.*` |
| `cryptocore.kdf` | `src.kdf.*` |
| `cryptocore.csprng` | `src.csprng` |

Имя дистрибутива — `cryptocore`, точка входа — `cryptocore`.

## Совместимость

- Python 3.9+;
- `pycryptodome==3.23.0` — только AES-примитив;
- OpenSSL CLI — только для тестов совместимости;
- API стабилен в пределах версии 1.x; изменения документируются в
  [`../CHANGELOG.md`](../CHANGELOG.md).

---

## Модуль `src.csprng`

### `generate_random_bytes(num_bytes: int) -> bytes`

Возвращает `num_bytes` криптографически стойких случайных байт из
`os.urandom()`.

**Параметры:**
- `num_bytes` (`int`): количество байт, `>= 0`.

**Возвращает:** `bytes` длины `num_bytes`.

**Вызывает:**
- `TypeError` — аргумент не `int` или `bool`;
- `ValueError` — отрицательное число;
- `CSPRNGError` — источник энтропии ОС недоступен или вернул неполный результат.

```python
from src.csprng import generate_random_bytes
key = generate_random_bytes(16)
```

**Безопасность:** единственный источник случайности в проекте. Модуль `random`
не используется.

### `CSPRNGError`

Исключение при недоступности системного CSPRNG.

---

## Модуль `src.modes.common`

### `get_block_cipher(key: bytes)`

Возвращает объект AES-ECB для шифрования/расшифрования одного 16-байтного блока.
Ключ должен быть 16 байт; иначе `ValueError`.

### `pkcs7_pad(data: bytes) -> bytes`

Дополняет данные по PKCS#7 до кратности 16 байтам. Если длина уже кратна 16,
добавляется целый блок.

### `pkcs7_unpad(data: bytes) -> bytes`

Проверяет и удаляет PKCS#7 padding. `ValueError` при неверной длине, значении
padding или несовпадении байтов.

### `split_into_blocks(data: bytes) -> list[bytes]`

Разбивает данные на блоки по 16 байт; последний блок может быть неполным.

### `xor_bytes(a: bytes, b: bytes) -> bytes`

Побайтовый XOR по длине более короткого аргумента.

### `check_iv(iv: bytes) -> None`

Проверяет, что IV ровно 16 байт. `ValueError` иначе.

---

## Модуль `src.modes` — режимы AES-128

Все функции принимают ключ 16 байт и возвращают `bytes`. Режимы ECB и CBC
используют PKCS#7; CFB, OFB, CTR, GCM — потоковые и не меняют длину данных.

### `encrypt_ecb(plaintext: bytes, key: bytes) -> bytes`
### `decrypt_ecb(ciphertext: bytes, key: bytes) -> bytes`

ECB. `decrypt_ecb` требует длину, кратную 16, и корректный padding; иначе
`ValueError`.

### `encrypt_cbc(plaintext: bytes, key: bytes, iv: bytes) -> bytes`
### `decrypt_cbc(ciphertext: bytes, key: bytes, iv: bytes) -> bytes`

CBC с PKCS#7. `iv` — 16 байт. `decrypt_cbc` требует ненулевую длину, кратную
16; иначе `ValueError`.

### `encrypt_cfb(plaintext: bytes, key: bytes, iv: bytes) -> bytes`
### `decrypt_cfb(ciphertext: bytes, key: bytes, iv: bytes) -> bytes`

CFB с сегментом 128 бит. Padding не используется.

### `encrypt_ofb(plaintext: bytes, key: bytes, iv: bytes) -> bytes`
### `decrypt_ofb(ciphertext: bytes, key: bytes, iv: bytes) -> bytes`

OFB. Шифрование и расшифрование совпадают по операции.

### `encrypt_ctr(plaintext: bytes, key: bytes, iv: bytes) -> bytes`
### `decrypt_ctr(ciphertext: bytes, key: bytes, iv: bytes) -> bytes`

CTR с 128-битным big-endian счётчиком. Шифрование и расшифрование совпадают.

```python
from src.modes.cbc import encrypt_cbc, decrypt_cbc
from src.csprng import generate_random_bytes

key = generate_random_bytes(16)
iv = generate_random_bytes(16)
ciphertext = encrypt_cbc(b"secret", key, iv)
assert decrypt_cbc(ciphertext, key, iv) == b"secret"
```

**Безопасность:** ECB не скрывает повторяющиеся блоки; для новых данных
используйте GCM. IV для CBC/CFB/OFB/CTR должен быть случайным и уникальным.

---

## Модуль `src.modes.gcm`

### `gf_mult(x: int, y: int) -> int`

Умножение в GF(2^128) по полиному `x^128 + x^7 + x^2 + x + 1` в представлении
GCM.

### `class GHASH`

Инкрементальный GHASH.

- `update(data) -> GHASH` — добавить данные;
- `pad() -> GHASH` — дополнить неполный блок нулями;
- `digest() -> bytes` — 16-байтный результат.

### `class GCM`

#### `GCM(key: bytes, nonce: bytes = None)`

Создаёт объект GCM. `key` — 16 байт; `nonce` — непустые байты, по умолчанию
генерируется при `encrypt()`.

#### `encrypt(plaintext: bytes, aad=b"") -> bytes`

Возвращает `nonce || ciphertext || tag` (tag 16 байт). `aad` — `bytes` или
итерируемое из кусков.

#### `decrypt(data: bytes, aad=b"", nonce: bytes = None) -> bytes`

Проверяет тег до расшифрования. `data` — `nonce || ciphertext || tag`; если
`nonce` передан явно, `data` — `ciphertext || tag`. При несовпадении тега
вызывает `AuthenticationError` и не возвращает открытый текст.

**Ошибки:** `ValueError` при неверной длине ключа/nonce или слишком коротких
данных; `AuthenticationError` при подмене AAD, шифртекста или тега.

### `encrypt_gcm(plaintext, key, aad=b"", nonce=None) -> bytes`
### `decrypt_gcm(data, key, aad=b"", nonce=None) -> bytes`

Обёртки над `GCM`.

**Безопасность:** никогда не повторяйте nonce с одним ключом. При отказе
аутентификации не используйте открытый текст.

---

## Модуль `src.hash`

### `class HashFunction`

Общий интерфейс:

- `update(data: bytes) -> HashFunction`;
- `digest() -> bytes`;
- `hexdigest() -> str` — hex в нижнем регистре;
- `hash(data: bytes) -> str` — `update` + `hexdigest`.

`digest()` не портит состояние: после него можно продолжать `update()`.

### `class SHA256`

SHA-256 по FIPS 180-4. Методы `copy()`, `padding(message_len)`,
`process_block(block)`, `update()`, `digest()`. Сообщение длиннее 2^64−1 бит
вызывает `ValueError`.

### `class SHA3_256`

SHA3-256 по FIPS 202 (Keccak-f[1600], rate 136 байт).

### `keccak_f1600(a: list[int]) -> list[int]`

Перестановка Keccak-f[1600] над 25 дорожками.

### `class BLAKE3`

BLAKE3 (дополнительный алгоритм). `update()`, `digest()`; `compress()` —
функция сжатия.

### `ALGORITHMS`

Словарь `{name: class}`: `sha256`, `sha3-256`, `blake3`.

```python
from src.hash import SHA256
assert SHA256().update(b"abc").hexdigest() == (
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
)
```

---

## Модуль `src.mac`

### `class HMAC`

`HMAC(key: bytes, hash_function: str = "sha256")` — HMAC по RFC 2104.

- `update(data) -> HMAC`;
- `digest() -> bytes`;
- `hexdigest() -> str`;
- `compute(message) -> str` — HMAC целого сообщения в hex, состояние объекта не
  меняется.

`ValueError` при неизвестной хеш-функции, `TypeError` при ключе не `bytes`.

### `class CMAC`

`CMAC(key: bytes)` — AES-128-CMAC по NIST SP 800-38B. Ключ ровно 16 байт.

- `update(data) -> CMAC`;
- `digest() -> bytes`;
- `hexdigest() -> str`;
- `compute(message) -> str`.

`ValueError` при неверной длине ключа.

### `constant_time_equal(a: bytes, b: bytes) -> bool`

Сравнение без раннего выхода; используется для HMAC/CMAC и GCM-тега.

```python
from src.mac import HMAC
assert HMAC(b"key").compute(b"data") == HMAC(b"key").compute(b"data")
```

---

## Модуль `src.kdf`

### `pbkdf2_hmac_sha256(password, salt, iterations, dklen) -> bytes`

PBKDF2-HMAC-SHA256 по RFC 2898.

**Параметры:**
- `password` (`str`/`bytes`) — пароль;
- `salt` (`str`/`bytes`) — salt; для `str` hex-строка распознаётся как hex,
  иначе кодируется UTF-8;
- `iterations` (`int >= 1`);
- `dklen` (`int >= 0`) — длина результата.

**Вызывает:** `TypeError` для неподдерживаемых типов, `ValueError` для
некорректных `iterations`/`dklen`.

### `derive_key(master_key: bytes, context: str, length: int = 32) -> bytes`

Детерминированная иерархия ключей:
`HMAC-SHA256(master_key, context || INT_32_BE(counter))`, обрезанная до `length`.
Разные `context` дают независимые ключи.

**Вызывает:** `TypeError`/`ValueError` при пустом master key, пустом/нестроковом
context или отрицательной длине.

```python
from src.kdf import derive_key
master = b"0" * 32
assert derive_key(master, "encryption", 32) != derive_key(master, "authentication", 32)
```

**Безопасность:** для паролей используйте PBKDF2 с солью и не менее 100000
итераций; `derive_key` предназначен для уже случайного master key.

---

## Модуль `src.aead`

### `class AuthenticationError`

Исключение при провале проверки подлинности AEAD/EtM.

### `derive_keys(master_key: bytes) -> tuple[bytes, bytes]`

Выводит `(K_e, K_m)` из master key через HMAC-SHA256 с разными метками.
`TypeError`/`ValueError` при неверном master key.

### `encrypt_then_mac(plaintext: bytes, master_key: bytes, aad: bytes = b"") -> bytes`

Возвращает `nonce || ciphertext || tag` (nonce 16 байт, tag HMAC-SHA256 32 байта).

### `decrypt_then_mac(data: bytes, master_key: bytes, aad: bytes = b"") -> bytes`

Проверяет HMAC до расшифрования. `AuthenticationError` при подмене AAD,
шифртекста или тега; `ValueError` при коротких данных.

```python
from src.aead import encrypt_then_mac, decrypt_then_mac
master = b"m" * 32
blob = encrypt_then_mac(b"secret", master, b"header")
assert decrypt_then_mac(blob, master, b"header") == b"secret"
```

---

## Модуль `src.file_io`

### `read_input_file(path: str) -> bytes`

Читает файл целиком в бинарном режиме. При ошибке печатает сообщение в `stderr`
и завершает процесс с кодом 1.

### `iter_input_chunks(path: str, chunk_size: int = 8192) -> Iterator[bytes]`

Читает файл кусками; `-` означает stdin. Используется хешированием и MAC.

### `write_output_file(path: str, data: bytes) -> None`

Пишет байты в файл; ошибки выводятся в `stderr`, код 1.

### `write_stdout(data: bytes) -> None`

Пишет байты в `sys.stdout.buffer`; корректно обрабатывает `BrokenPipeError`.

### `is_same_file(input_path: str, output_path: str) -> bool`

Проверяет совпадение файлов с учётом символических и жёстких ссылок.

---

## Версия и совместимость

Текущая версия — **1.0.0**. API рассчитан на Python 3.9+. Совместимость с
OpenSSL: CBC/CFB/OFB/CTR и PBKDF2 проверяются в тестах; `openssl enc` не
поддерживает AEAD, поэтому GCM проверяется по NIST-векторам и `pycryptodome`.
Подробности — в [`../CHANGELOG.md`](../CHANGELOG.md) и
[`TESTING.md`](TESTING.md).
