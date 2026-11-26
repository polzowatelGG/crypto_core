# CryptoCore — руководство разработчика

Версия **1.0.0**. Документ описывает архитектуру, разработку, тестирование и
релизный процесс.

## 1. Архитектура

```text
CLI (src.cli_parser)
 ├── src.file_io          чтение/запись, ошибки
 ├── src.csprng           os.urandom: ключи, IV, nonce, salt
 ├── src.modes            AES-128: ECB, CBC, CFB, OFB, CTR, GCM
 ├── src.hash             SHA-256, SHA3-256, BLAKE3
 ├── src.mac              HMAC-SHA256, AES-CMAC
 ├── src.kdf              PBKDF2-HMAC-SHA256, иерархия ключей
 └── src.aead             Encrypt-then-MAC, AuthenticationError
```

Зависимости направлены сверху вниз. `src.modes.gcm` использует
`src.aead.errors`, `src.mac` и `src.csprng`; `src.kdf` использует `src.mac` и
`src.hash`. Циклических импортов нет.

### Потоки данных

- **Шифрование:** аргументы → проверка ключа/IV/AAD → чтение файла → режим →
  `<IV/nonce><шифртекст><tag?>` → запись.
- **Хеширование/MAC:** аргументы → чтение кусками по 8192 байта → `update()` →
  `digest()` → `HASH  PATH` → stdout или `--output`.
- **KDF:** пароль → PBKDF2 или master key → `derive_key` → ключ → stdout/файл.

## 2. Разработка

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
pip install -e .
```

`requirements.txt` фиксирует `pycryptodome==3.23.0`. OpenSSL CLI нужен только
для тестов; версия не фиксируется, но используется OpenSSL 3+ (команда
`openssl kdf`).

### Структура

```text
src/
├── cli_parser.py
├── csprng.py
├── file_io.py
├── modes/       common, ecb, cbc, cfb, ofb, ctr, gcm
├── hash/        common, sha256, sha3_256, blake3
├── mac/         hmac, cmac
├── kdf/         pbkdf2, hkdf
└── aead/        etm, errors
tests/
├── unit/        модульные тесты
├── integration/ CLI и внешние инструменты
├── vectors/     KAT-векторы
└── run_tests.py
```

## 3. Тестирование

### Запуск

```bash
python3 tests/run_tests.py          # весь набор
python3 -m unittest discover -s tests
python3 -m unittest -v tests.unit.test_gcm
```

`run_tests.py` обнаруживает `tests/unit`, `tests/integration` и `tests/vectors`.
`unittest discover` также работает благодаря `__init__.py` в подкаталогах.

### Покрытие

```bash
pip install coverage
python3 -m coverage run --source=src -m unittest discover -s tests
python3 -m coverage report -m
```

Для корректного покрытия CLI subprocess-тестов используется
`COVERAGE_PROCESS_START` и `sitecustomize.py`; итоговое покрытие — **94%**.

### Бенчмарки

```bash
python3 -m tests.bench_hash
python3 -m tests.bench_kdf
python3 -m tests.bench_aes
```

### Большие файлы

Тест хеширования 1 ГБ:

```bash
CRYPTOCORE_LARGE_TEST=1 python3 -m unittest tests.integration.test_dgst_cli.TestLargeFile
```

Тест AES 1 ГБ:

```bash
CRYPTOCORE_LARGE_TEST=1 python3 -m unittest tests.integration.test_large_aes
```

Тесты больших файлов отключены по умолчанию: они медленные и требуют много
памяти/диска.

## 4. Соглашения кода

- Python 3.9+, аннотации типов у публичных функций.
- Публичные функции и классы имеют `#`-комментарий: назначение, параметры,
  возврат, исключения.
- Приватные helpers начинаются с `_`.
- Ошибки ввода-вывода — через `src.file_io`, понятное сообщение в `stderr`, код 1.
- Криптографические ошибки — `ValueError`/`TypeError`; аутентификация —
  `AuthenticationError`.
- Секреты не логируются; MAC/теги сравниваются за постоянное время.
- Новые режимы добавляются в `src/modes/`, регистрируются в `cli_parser` и
  получают unit + integration + KAT тесты.

## 5. Добавление нового режима

1. Создать `src/modes/<mode>.py` с `encrypt_*`/`decrypt_*`.
2. Проверить длину ключа/IV, padding и обработку неполного блока.
3. Добавить CLI-аргументы и ветку в `run_enc`.
4. Добавить NIST-вектор в `tests/vectors` или `tests/unit`.
5. Добавить round-trip и негативные тесты.
6. Обновить `../README.md`, `API.md`, `USERGUIDE.md`, `../CHANGELOG.md`.

## 6. Релиз

1. Обновить версию в `../setup.py`, `API.md`, `../CHANGELOG.md`.
2. Запустить `python3 tests/run_tests.py`.
3. Проверить `bash tests/openssl_compat.sh`.
4. Обновить `../CHANGELOG.md`/`TESTING.md` при необходимости.
5. Собрать пакет: `python3 -m build` (если установлен `build`).

## 7. Безопасность разработки

- Не коммитить реальные ключи/пароли; тестовые ключи — только тестовые данные.
- Использовать CSPRNG (`src.csprng`) для всех ключей, IV, nonce, salt.
- Проверять аутентификацию до расшифрования (GCM, EtM).
- Не сравнивать MAC/теги обычным `==`; использовать `constant_time_equal`.
- Не добавлять `eval`, `pickle`, небезопасные временные файлы.
- Ограничения pure Python: нет защиты от side-channel, скорость ниже C.
