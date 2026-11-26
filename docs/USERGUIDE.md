# CryptoCore — руководство пользователя

Версия **1.0.0**. CryptoCore — консольный инструмент для шифрования файлов
AES-128, хеширования, HMAC/CMAC и получения ключей из паролей.

## 1. Установка

### macOS / Linux

```bash
cd CryptoCore
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
pip install -e .
cryptocore --help
```

### Windows (PowerShell)

```powershell
cd CryptoCore
py -m venv venv
venv\Scripts\Activate.ps1
pip install -r requirements.txt
pip install -e .
cryptocore --help
```

Если установка пакета не нужна, запускайте из корня проекта:

```bash
python3 -m src.cli_parser --help
python3 -m src.cli_parser dgst --help
python3 -m src.cli_parser derive --help
```

Требования: Python 3.9+, `pycryptodome==3.23.0`. OpenSSL нужен только для
тестов совместимости.

## 2. Быстрый старт

```bash
# 1. Зашифровать файл в GCM (ключ сгенерируется и напечатается)
cryptocore --algorithm aes --mode gcm --encrypt \
    --input secret.txt --output secret.enc --aad aabbccdd

# 2. Расшифровать тем же ключом и AAD
cryptocore --algorithm aes --mode gcm --decrypt \
    --key <KEY_ИЗ_ПЕРВОГО_ЗАПУСКА> \
    --input secret.enc --output secret.dec --aad aabbccdd
```

## 3. Шифрование и расшифрование

### 3.1. Общий синтаксис

```bash
cryptocore --algorithm aes --mode MODE --encrypt|--decrypt \
    --key HEX_KEY [--iv HEX_IV] [--aad HEX_AAD] \
    --input INPUT_FILE [--output OUTPUT_FILE]
```

- `--key` — 16 байт (32 hex-символа). При шифровании необязателен: если не
  указан, ключ генерируется и печатается в `stdout`.
- `--iv` — только при расшифровании. Для CBC/CFB/OFB/CTR — 16 байт, для GCM —
  12 байт.
- `--aad` — только для GCM, hex-строка, необязательна.
- `--output` — если не указан, используется `<input>.enc` / `<input>.dec`.

### 3.2. ECB

```bash
cryptocore --algorithm aes --mode ecb --encrypt \
    --key 2b7e151628aed2a6abf7158809cf4f3c \
    --input plain.txt --output plain.ecb
cryptocore --algorithm aes --mode ecb --decrypt \
    --key 2b7e151628aed2a6abf7158809cf4f3c \
    --input plain.ecb --output plain.dec
```

ECB не использует IV. Режим оставлен как учебный: одинаковые блоки дают
одинаковый шифртекст, для реальных данных используйте GCM.

### 3.3. CBC, CFB, OFB, CTR

```bash
for MODE in cbc cfb ofb ctr; do
  cryptocore --algorithm aes --mode "$MODE" --encrypt \
      --key 2b7e151628aed2a6abf7158809cf4f3c \
      --input plain.txt --output "plain.$MODE"
  cryptocore --algorithm aes --mode "$MODE" --decrypt \
      --key 2b7e151628aed2a6abf7158809cf4f3c \
      --input "plain.$MODE" --output "plain.$MODE.dec"
  cmp plain.txt "plain.$MODE.dec" && echo "$MODE OK"
done
```

При шифровании IV генерируется случайно и записывается в начало файла:
`<16 байт IV><шифртекст>`. При расшифровании без `--iv` он читается оттуда же.

### 3.4. GCM и associated data

GCM обеспечивает конфиденциальность и аутентификацию. AAD не шифруется, но
аутентифицируется.

```bash
KEY=2b7e151628aed2a6abf7158809cf4f3c
AAD=aabbccddeeff

cryptocore --algorithm aes --mode gcm --encrypt \
    --key $KEY --input plain.txt --output plain.gcm --aad $AAD

cryptocore --algorithm aes --mode gcm --decrypt \
    --key $KEY --input plain.gcm --output plain.gcm.dec --aad $AAD
```

Формат GCM-файла: `<12 байт nonce><шифртекст><16 байт tag>`.

Если AAD или данные изменены:

```text
[ERROR] Аутентификация не пройдена: неверный AAD или изменённые шифртекст/тег.
```

Код возврата 1, выходной файл не создаётся.

### 3.5. Генерация ключа

```bash
cryptocore --algorithm aes --mode ctr --encrypt \
    --input plain.txt --output plain.ctr
# stdout: [INFO] Generated random key: <32 hex>
```

Ключ печатается один раз и **не** записывается в шифртекст. Сохраните его.

### 3.6. Явный IV при расшифровании

Для файлов, зашифрованных OpenSSL или другим инструментом:

```bash
cryptocore --algorithm aes --mode cbc --decrypt \
    --key 2b7e151628aed2a6abf7158809cf4f3c \
    --iv aabbccddeeff00112233445566778899 \
    --input ciphertext.bin --output plain.txt
```

## 4. Хеширование

```bash
cryptocore dgst --algorithm sha256 --input document.pdf
# HASH  document.pdf

cryptocore dgst --algorithm sha3-256 --input backup.tar --output backup.sha3
cryptocore dgst --algorithm blake3 --input file.bin
echo -n "abc" | cryptocore dgst --algorithm sha256 --input -
```

Поддерживаются `sha256`, `sha3-256`, `blake3`. Хеш и путь печатаются в формате
`*sum`-утилит; `--output` пишет ту же строку в файл.

## 5. HMAC и AES-CMAC

```bash
# HMAC-SHA256
cryptocore dgst --hmac --key 00112233445566778899aabbccddeeff \
    --input message.txt

# Сохранить и проверить
cryptocore dgst --hmac --key 00112233445566778899aabbccddeeff \
    --input message.txt --output message.hmac
cryptocore dgst --hmac --key 00112233445566778899aabbccddeeff \
    --input message.txt --verify message.hmac
# [OK] HMAC verification successful

# AES-CMAC (ключ 16 байт)
cryptocore dgst --cmac --key 2b7e151628aed2a6abf7158809cf4f3c \
    --input message.txt
```

При несовпадении MAC — `[ERROR] HMAC verification failed` и код 1.

## 6. Получение ключей

```bash
# PBKDF2-HMAC-SHA256; salt hex, 100000 итераций, ключ 32 байта
cryptocore derive --password "MySecurePassword123!" \
    --salt a1b2c3d4e5f601234567890123456789 \
    --iterations 100000 --length 32
# KEY_HEX  SALT_HEX

# Salt сгенерируется случайно (16 байт)
cryptocore derive --password "AnotherPassword" --iterations 500000 --length 16

# Сохранить сырой ключ в файл (salt в файл не пишется)
cryptocore derive --password "app_key" \
    --salt 00112233445566778899aabbccddeeff \
    --iterations 10000 --length 32 --output app.key
```

Иерархия ключей из Python:

```python
from src.kdf import derive_key
master = b"0" * 32
enc_key = derive_key(master, "encryption", 32)
mac_key = derive_key(master, "authentication", 32)
```

## 7. Устранение неполадок

| Сообщение / symptom | Причина | Решение |
|---|---|---|
| `--key обязателен при --decrypt` | расшифрование без ключа | передайте `--key` |
| `Для AES-128 нужно 16 байт` | неверная длина ключа | 32 hex-символа |
| `IV должен быть длиной 16 байт` | IV не 16 байт | используйте 16 байт для CBC/CFB/OFB/CTR |
| `Nonce для GCM должен быть длиной 12 байт` | неверный nonce | 24 hex-символа |
| `Padding повреждён` | неверный ключ, IV или файл повреждён | проверьте ключ/IV |
| `Аутентификация не пройдена` | неверный AAD, подмена данных/тега | проверьте AAD и файл; не используйте результат |
| `входной файл слишком короткий` | нет полного IV/nonce | проверьте формат файла |
| `--output совпадает с --input` | защита от перезаписи | укажите другой файл |
| `openssl kdf` даёт другой ключ | OpenSSL по умолчанию SHA1/ASCII-salt | используйте `digest:SHA256` и `hexsalt` |
| `AEAD ciphers not supported` | `openssl enc` не поддерживает GCM | используйте CryptoCore или `pycryptodome` |

Коды возврата: `0` — успех, `1` — ошибка выполнения/аутентификации, `2` —
ошибка аргументов `argparse`.

## 8. Лучшие практики безопасности

### Ключи

- Генерируйте ключи через CSPRNG (`--key` не указывайте при шифровании) или
  используйте `derive`.
- Храните ключи отдельно от шифртекста, с правами `0600`.
- Не используйте один ключ для шифрования и MAC; в GCM/EtM это уже разделено.
- Никогда не повторяйте nonce GCM с одним ключом.

### Выбор режима

- Для новых данных — **GCM** (конфиденциальность + целостность).
- CBC/CTR без MAC не дают целостности.
- ECB — только учебный пример, не для реальных данных.
- CFB/OFB — потоковые режимы; используйте уникальный IV.

### Пароли

- Только PBKDF2/Argon2/scrypt, не прямой хеш пароля.
- Минимум 100000 итераций PBKDF2, уникальный salt не менее 16 байт.
- Пароль в `--password` виден в списке процессов; в production читайте его из
  защищённого источника.

## 9. Шпаргалка

| Задача | Команда |
|---|---|
| Зашифровать GCM | `cryptocore --algorithm aes --mode gcm --encrypt --input f --output f.enc --aad HEX` |
| Расшифровать GCM | `cryptocore --algorithm aes --mode gcm --decrypt --key K --input f.enc --output f --aad HEX` |
| CBC | `cryptocore --algorithm aes --mode cbc --encrypt --key K --input f --output f.enc` |
| Хеш SHA-256 | `cryptocore dgst --algorithm sha256 --input f` |
| HMAC | `cryptocore dgst --hmac --key K --input f` |
| Проверить HMAC | `cryptocore dgst --hmac --key K --input f --verify f.hmac` |
| CMAC | `cryptocore dgst --cmac --key K --input f` |
| PBKDF2 | `cryptocore derive --password P --salt HEX --iterations 100000 --length 32` |
| Запустить тесты | `python3 tests/run_tests.py` |

## 10. Сравнение с OpenSSL и GPG

| Задача | CryptoCore | OpenSSL | GPG |
|---|---|---|---|
| AES-CBC файл | `--mode cbc` | `openssl enc -aes-128-cbc` | `gpg -c` |
| AES-GCM + AAD | `--mode gcm --aad HEX` | `openssl enc` не поддерживает AEAD | нет прямого аналога |
| SHA-256 | `cryptocore dgst` | `openssl dgst -sha256` | `gpg --print-md SHA256` |
| HMAC | `dgst --hmac` | `openssl dgst -mac HMAC` | `gpg --print-mac` |
| PBKDF2 | `cryptocore derive` | `openssl kdf ... PBKDF2` | нет |
| Ключи/сертификаты | нет | да | да |

CryptoCore — учебный инструмент и не заменяет GPG/OpenSSL для управления
ключами, сертификатами и production-шифрования.
