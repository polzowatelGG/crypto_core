# CryptoCore

CLI-инструмент для шифрования и расшифрования файлов с помощью AES-128 в режимах ECB, CBC, CFB, OFB, CTR и [GCM](#аутентифицированное-шифрование-aead), вычисления хешей файлов (SHA-256, SHA3-256, BLAKE3) — команда [`dgst`](#хеширование-команда-dgst), а также кодов аутентификации сообщений [HMAC и AES-CMAC](#коды-аутентификации-hmac-и-aes-cmac) — `dgst --hmac` / `dgst --cmac`.

## Зависимости

- Python 3.9+
- [pycryptodome](https://pypi.org/project/pycryptodome/) — используется **только** как примитив AES (шифрование/расшифрование одного 16-байтного блока). Логика всех режимов (ECB, CBC, CFB, OFB, CTR), GCM (GHASH, умножение в GF(2¹²⁸)) и padding PKCS#7 реализована самостоятельно.
- OpenSSL CLI — только для тестов совместимости.
- [blake3](https://pypi.org/project/blake3/) — необязательно, только как эталон в тестах BLAKE3 (`pip install blake3`). Все хеш-функции реализованы самостоятельно и внешних зависимостей не имеют.
- `curl`, `unzip`, C-компилятор и `make` — только для статистических тестов NIST STS.

## Сборка / установка

```bash
# 1. Создать и активировать виртуальное окружение
python3 -m venv venv
source venv/bin/activate      # Windows: venv\Scripts\activate

# 2. Установить зависимости
pip install -r requirements.txt

# 3. Установить сам инструмент (регистрирует команду `cryptocore`)
pip install -e .
```

После этого команда `cryptocore` доступна прямо из терминала (в активированном venv).

Без установки пакета инструмент можно запускать и так:

```bash
python3 -m src.cli_parser [аргументы]
```

## Аргументы шифрования

| Аргумент | Описание |
| --- | --- |
| `--algorithm` | Шифр (сейчас — только `aes`) |
| `--mode` | Режим работы: `ecb`, `cbc`, `cfb`, `ofb`, `ctr`, `gcm` |
| `--encrypt` / `--decrypt` | Ровно один из флагов — операция шифрования/расшифрования |
| `--key` | Ключ в виде hex-строки (32 hex-символа = 16 байт для AES-128). **Обязателен при `--decrypt`**; при `--encrypt` необязателен — без него ключ генерируется, см. ниже |
| `--iv` | IV/nonce в виде hex-строки: 16 байт для CBC/CFB/OFB/CTR, 12 байт для GCM. **Только при `--decrypt`**, см. ниже |
| `--aad` | Associated data в виде hex-строки. Только для `--mode gcm`; если не указан — пусто, см. [AEAD](#аутентифицированное-шифрование-aead) |
| `--input` | Путь к входному файлу |
| `--output` | Путь к выходному файлу (опционально — по умолчанию `<input>.enc` / `<input>.dec`) |

## Режимы

| Режим | Схема | Padding | IV |
| --- | --- | --- | --- |
| `ecb` | `C_i = E_k(P_i)` | PKCS#7 | не используется |
| `cbc` | `C_i = E_k(P_i ⊕ C_{i-1})`, `C_0 = IV` | PKCS#7 | 16 байт |
| `cfb` | `C_i = P_i ⊕ E_k(C_{i-1})`, сегмент 128 бит | нет | 16 байт |
| `ofb` | `O_i = E_k(O_{i-1})`, `C_i = P_i ⊕ O_i` | нет | 16 байт |
| `ctr` | `C_i = P_i ⊕ E_k(IV + i)`, счётчик — 128-битное big-endian число | нет | 16 байт |
| `gcm` | CTR с `J0+1, J0+2, …` + GHASH-тег | нет | nonce 12 байт |

В потоковых режимах (CFB, OFB, CTR, GCM) шифртекст имеет ровно ту же длину, что и открытый текст: неполный последний блок обрабатывается без дополнения. В GCM к шифртексту добавляется 16-байтный тег аутентификации.

## Работа с IV

- **Шифрование** (`cbc`, `cfb`, `ofb`, `ctr`): IV генерируется автоматически через CSPRNG проекта (`generate_random_bytes(16)`, см. [CSPRNG](#csprng)) и записывается в начало выходного файла. Формат файла:

  ```
  <16 байт IV><шифртекст>
  ```

- **Шифрование GCM**: вместо 16-байтного IV генерируется случайный **12-байтный nonce**, а в конец добавляется 16-байтный тег:

  ```
  <12 байт nonce><шифртекст><16 байт tag>
  ```

  Флаг `--iv` при шифровании **запрещён** — IV/nonce генерируется автоматически.
- **Расшифрование:**
  - без `--iv` — первые 16 байт (для GCM — 12) входного файла считаются IV/nonce, остаток — шифртекстом (формат, который создаёт сам CryptoCore). Если файл короче, выдаётся ошибка;
  - с `--iv <hex>` — весь входной файл считается шифртекстом (для GCM — шифртекстом с тегом), а IV/nonce берётся из аргумента (например, для файлов, зашифрованных OpenSSL).
- В режиме `ecb` IV не используется: выходной файл не содержит IV, а `--iv` недопустим — инструмент завершится с ошибкой.

## Аутентифицированное шифрование (AEAD)

AEAD (Authenticated Encryption with Associated Data) объединяет конфиденциальность и аутентификацию: помимо шифрования данных режим вычисляет тег, который зависит от ключа, шифртекста и **associated data (AAD)**. AAD не шифруется, но аутентифицируется — это удобно для заголовков, номеров версий, идентификаторов сессии и других метаданных, которые должны остаться открытыми, но не могут быть подменены.

Ключевое свойство AEAD — **катастрофический отказ**: если AAD, шифртекст или тег изменены, расшифрование не выдаёт ни одного байта открытого текста и завершается ошибкой. Нельзя «расшифровать, а потом проверить»: проверка тега выполняется **до** расшифрования.

### GCM

Режим [`gcm`](src/modes/gcm.py) реализован по NIST SP 800-38D с нуля поверх AES-128 из предыдущих спринтов:

1. `H = AES_K(0¹²⁸)`; для 12-байтного nonce `J0 = nonce ‖ 0³¹ ‖ 1`.
2. Шифртекст — AES-CTR со счётчиком `J0+1, J0+2, …` (инкремент только младших 32 бит).
3. Тег `T = AES_K(J0) ⊕ GHASH_H(AAD ‖ C ‖ длины)`; GHASH умножает блоки в GF(2¹²⁸) по многочлену `x¹²⁸ + x⁷ + x² + x + 1`.
4. Выходной файл: `nonce (12 байт) ‖ ciphertext ‖ tag (16 байт)`.

AAD можно подавать как одну строку байтов или как итерируемое из кусков — GHASH обрабатывает их по частям и не требует хранить всё AAD в памяти.

```bash
# GCM-шифрование с AAD
$ cryptocore --algorithm aes --mode gcm --encrypt \
    --key 2b7e151628aed2a6abf7158809cf4f3c \
    --input plaintext.txt --output ciphertext.bin \
    --aad aabbccddeeff

# Расшифрование с тем же AAD (nonce читается из начала файла)
$ cryptocore --algorithm aes --mode gcm --decrypt \
    --key 2b7e151628aed2a6abf7158809cf4f3c \
    --input ciphertext.bin --output decrypted.txt \
    --aad aabbccddeeff
> Расшифрование файла 'ciphertext.bin' в 'decrypted.txt' ...

# Неверный AAD: открытый текст не выводится, выходной файл не создаётся
$ cryptocore --algorithm aes --mode gcm --decrypt \
    --key 2b7e151628aed2a6abf7158809cf4f3c \
    --input ciphertext.bin --output should_fail.txt \
    --aad deadbeef
> [ERROR] Аутентификация не пройдена: неверный AAD или изменённые шифртекст/тег.
> Exit code: 1
```

`--aad` необязателен: без него AAD считается пустым. Для GCM `--iv` при расшифровании принимает 12-байтный nonce (24 hex-символа); при шифровании nonce всегда генерируется случайно через CSPRNG.

**Предупреждения.**
- Повторное использование nonce с одним ключом в GCM **катастрофически** ломает и конфиденциальность, и аутентификацию. Инструмент генерирует новый случайный nonce при каждом шифровании; не подменяйте его вручную.
- При неверном AAD, изменённом шифртексте или теге расшифрование завершается с ненулевым кодом, а выходной файл не создаётся. Это нормальное поведение, а не сбой: данные могли быть подменены.
- AAD обеспечивает только аутентификацию, но **не конфиденциальность** — он остаётся открытым.
- GCM-тег 16 байт; усечённые теги не поддерживаются.

### Encrypt-then-MAC

Общая схема Encrypt-then-MAC реализована в [`src/aead/etm.py`](src/aead/etm.py) как составная функция: CTR для шифрования + HMAC-SHA256 из спринта 5 для аутентификации.

```
C = CTR(K_e, P)
T = HMAC(K_m, nonce ‖ C ‖ AAD)
output = nonce ‖ C ‖ T
```

`K_e` и `K_m` выводятся из master key через HMAC-SHA256 с разными метками, поэтому ключи шифрования и MAC независимы. Nonce входит в аутентифицируемые данные, иначе его подмена осталась бы незамеченной. При расшифровании тег проверяется за постоянное время **до** вызова CTR.

```python
from src.aead import encrypt_then_mac, decrypt_then_mac, AuthenticationError

master = bytes.fromhex("00112233445566778899aabbccddeeff"
                       "ffeeddccbbaa99887766554433221100")
blob = encrypt_then_mac(b"secret", master, b"header")
assert decrypt_then_mac(blob, master, b"header") == b"secret"

try:
    decrypt_then_mac(blob, master, b"wrong header")
except AuthenticationError:
    print("данные или AAD подменены")
```

Схема не имеет отдельного флага CLI: режим `--mode gcm` — штатный AEAD-интерфейс утилиты, а Encrypt-then-MAC доступен как библиотечная функция и проверяется тестами `tests/test_aead.py`.

## Генерация ключа

Если при **шифровании** не указать `--key`, инструмент:

1. генерирует случайный 16-байтный (128-битный) ключ через CSPRNG;
2. сразу выводит его **один раз** в `stdout` с меткой `[INFO] Generated random key:`;
3. шифрует файл этим ключом.

Ключ **не записывается** в выходной файл — сохранить его должен сам пользователь. Без ключа расшифровать файл невозможно.

```bash
$ cryptocore --algorithm aes --mode ctr --encrypt --input plaintext.txt --output ciphertext.bin
[INFO] Generated random key: 5f1c0e9a8b7d6c4e3a2f1b0c9d8e7f6a
Шифрование файла 'plaintext.txt' в 'ciphertext.bin' с использованием алгоритма aes в режиме ctr.
IV (записан в начало выходного файла): 3c9e...

# Расшифрование — ключ обязателен
$ cryptocore --algorithm aes --mode ctr --decrypt --key 5f1c0e9a8b7d6c4e3a2f1b0c9d8e7f6a \
    --input ciphertext.bin --output decrypted.txt
```

При **расшифровании** `--key` обязателен: без него инструмент выводит ошибку и завершается с ненулевым кодом.

**Предупреждение о слабом ключе.** Если переданный через `--key` ключ выглядит слабым, в `stderr` выводится `[WARNING]`, но операция выполняется. Слабым считается ключ:
- все байты которого одинаковые (`0000…00`, `ffff…ff`);
- байты которого идут подряд по возрастанию или убыванию (`000102…0f`, `0f0e…00`);
- составленный всего из двух различных байт (`abab…ab`).

Поэтому примеры с ключом `000102030405060708090a0b0c0d0e0f` ниже работают, но печатают такое предупреждение.

## CSPRNG

Модуль [`src/csprng.py`](src/csprng.py) — единственный источник случайности в проекте. Функция `generate_random_bytes(num_bytes: int) -> bytes` используется для генерации ключей и всех IV.

Свойства безопасности:
- Источник — `os.urandom()`, то есть системный CSPRNG операционной системы: `getentropy()`/`getrandom()` в macOS и Linux, `BCryptGenRandom` в Windows. Его состояние регулярно пополняется энтропией из ядра ОС, а выход вычислительно неотличим от случайного и непредсказуем даже при знании предыдущих выходов.
- Модуль `random` (Mersenne Twister) **не используется**: по 624 выходам его состояние восстанавливается полностью, и все дальнейшие значения становятся предсказуемыми.
- Ошибки обрабатываются явно. Если ОС не может выдать случайные байты (`OSError`, `NotImplementedError`) или вернула меньше байт, чем запрошено, выбрасывается `CSPRNGError` с понятным сообщением, а CLI завершается с ошибкой. Шифрование на слабой случайности не выполняется.
- Некорректные аргументы (отрицательная длина, не-`int`) дают `ValueError`/`TypeError`.

## Хеширование: команда `dgst`

Подкоманда `dgst` вычисляет message digest файла. Она отделена от шифрования и не принимает его аргументы.

```bash
cryptocore dgst --algorithm ALGORITHM --input INPUT_FILE [--output FILE]
```

| Аргумент | Описание |
| --- | --- |
| `--algorithm` | Хеш-функция: `sha256`, `sha3-256` или `blake3` |
| `--input` | Путь к входному файлу; `-` — стандартный ввод |
| `--output` | Необязательно: записать результат в файл вместо `stdout` (в том же формате) |

- Вывод — в формате `*sum`-утилит: `HASH_VALUE  INPUT_FILE_PATH` (хеш в нижнем регистре, два пробела, путь), строка заканчивается переводом строки. Если в имени файла есть `\` или перевод строки, они экранируются, а строка начинается с `\`, как в `sha256sum`.
- `--iv`, `--mode`, `--encrypt`, `--decrypt` с `dgst` недопустимы: инструмент завершается с ошибкой и ничего не печатает в `stdout`. `--key` и `--verify` допустимы только вместе с `--hmac`/`--cmac` (см. [ниже](#коды-аутентификации-hmac-и-aes-cmac)).
- Файл читается в бинарном режиме кусками по 8192 байта, поэтому потребление памяти не зависит от размера файла.
- Ошибки ввода-вывода (нет файла, каталог вместо файла, нет прав, несуществующий каталог для `--output`) выводятся понятным сообщением в `stderr`, код возврата 1. Если `--output` указывает на сам входной файл (в том числе через ссылку), команда отказывается его перезаписывать.

### Примеры

```bash
# Базовое вычисление хеша
$ cryptocore dgst --algorithm sha256 --input document.pdf
5d5b09f6dcb2d53a5fffc60c4ac0d55fb052072fa2fe5d95f011b5d5d5b0b0b5  document.pdf

# Запись хеша в файл вместо stdout
$ cryptocore dgst --algorithm sha3-256 --input backup.tar --output backup.sha3

# Стандартный ввод
$ echo -n "abc" | cryptocore dgst --algorithm sha256 --input -
ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  -

# Сверка с системной утилитой (на macOS вместо sha256sum — shasum -a 256)
$ cryptocore dgst --algorithm sha256 --input large_file.iso > my_hash.txt
$ sha256sum large_file.iso > system_hash.txt
$ diff my_hash.txt system_hash.txt   # различий нет

# Проверка целостности по сохранённому хешу
$ cryptocore dgst --algorithm sha256 --input file.bin --output file.sha256
$ sha256sum -c file.sha256
file.bin: OK
```

### Реализованные алгоритмы

Все три алгоритма реализованы с нуля (без `hashlib`) в [`src/hash/`](src/hash/), с общим интерфейсом `update()` / `digest()` / `hexdigest()` ([`common.py`](src/hash/common.py)). `digest()` не портит состояние: после него можно продолжать `update()`.

| Алгоритм | Стандарт | Конструкция | Блок | Выход | Раундов |
| --- | --- | --- | --- | --- | --- |
| `sha256` | NIST FIPS 180-4 | Merkle–Damgård, функция сжатия Дэвиса–Мейера | 512 бит | 256 бит | 64 |
| `sha3-256` | NIST FIPS 202 | губка Keccak-f[1600], rate 1088 бит, capacity 512 бит | 1088 бит | 256 бит | 24 |
| `blake3` | спецификация BLAKE3 (2020) | дерево Меркла из чанков по 1024 байта, сжатие на основе ChaCha | 512 бит | 256 бит | 7 |

**SHA-256** ([`sha256.py`](src/hash/sha256.py)). Сообщение дополняется битом `1`, нулями до 448 mod 512 и 64-битной длиной в битах (big-endian), затем обрабатывается блоками по 512 бит. Начальные значения `H0` — первые 32 бита дробных частей квадратных корней первых 8 простых чисел; раундовые константы `K` — кубических корней первых 64 простых. Расписание сообщения расширяет 16 слов до 64, в каждом раунде используются функции `Ch`, `Maj`, `Σ0`, `Σ1`. Длина сообщения ограничена 2^64 − 1 бит, превышение даёт `ValueError`.

**SHA3-256** ([`sha3_256.py`](src/hash/sha3_256.py)). Состояние 5×5 дорожек по 64 бита. Блоки по 136 байт (rate) впитываются через XOR, после каждого — перестановка Keccak-f[1600] из 24 раундов θ, ρ, π, χ, ι. Смещения ρ и константы ι вычисляются по формулам FIPS 202 (LFSR), а не задаются таблицей. Padding — `pad10*1` с доменным суффиксом SHA-3 `01` (первый байт `0x06`, последний бит `0x80`). Выжимается 256 бит.

**BLAKE3** ([`blake3.py`](src/hash/blake3.py)). Третий алгоритм, сверх требований ТЗ. Вход режется на чанки по 1024 байта, чанк — на блоки по 64 байта; функция сжатия — 7 раундов функции `G` (ARX) над матрицей 4×4 с перестановкой слов сообщения между раундами. Значения цепочки чанков объединяются в бинарное дерево Меркла через стек, флаги `CHUNK_START`, `CHUNK_END`, `PARENT`, `ROOT` разделяют домены.

### Свойства безопасности

| | SHA-256 | SHA3-256 | BLAKE3 |
| --- | --- | --- | --- |
| Стойкость к коллизиям | 128 бит | 128 бит | 128 бит |
| Стойкость к нахождению прообраза | 256 бит | 256 бит | 128 бит (заявленная авторами) |
| Атака удлинения сообщения (length extension) | **уязвим** | стойкий | стойкий |
| Известные практические атаки на полный алгоритм | нет | нет | нет |

- Стойкость к коллизиям 256-битного хеша ограничена парадоксом дней рождения: ≈ 2^128 операций. Авторы BLAKE3 заявляют 128-битную стойкость для всех целей, включая прообраз: у алгоритма всего 7 раундов и меньший запас прочности, зато он заметно быстрее.
- **SHA-256 уязвим к атаке удлинения сообщения**: по `H(m)` и длине `m` можно вычислить `H(m ‖ padding ‖ x)`, не зная `m`. Поэтому конструкция `H(key ‖ message)` как MAC с SHA-256 небезопасна — нужен HMAC. У SHA3-256 выход не раскрывает внутреннее состояние (capacity 512 бит не выдаётся наружу), у BLAKE3 корневой узел помечен флагом `ROOT`, поэтому оба к этой атаке стойки.
- Хеш обеспечивает только **целостность**, но не подлинность: злоумышленник, подменивший файл, может пересчитать и хеш. Для подлинности нужен ключ — [HMAC](#коды-аутентификации-hmac-и-aes-cmac).
- Реализации учебные и написаны на чистом Python: они медленные (≈ 0,4–0,7 МБ/с, см. [TESTING.md](TESTING.md#производительность-test-6)) и не защищены от атак по сторонним каналам. Для хеширования открытых данных это не важно.

## Коды аутентификации: HMAC и AES-CMAC

Хеш защищает только от случайной порчи данных: подменивший файл может пересчитать и хеш. MAC (message authentication code) зависит ещё и от секретного ключа, поэтому без ключа корректный MAC для изменённого файла не вычислить. Это даёт и **целостность**, и **подлинность** (данные пришли от владельца ключа).

```bash
cryptocore dgst [--algorithm ALGORITHM] --hmac --key HEX_KEY --input INPUT_FILE [--output FILE | --verify FILE]
cryptocore dgst --cmac --key HEX_KEY --input INPUT_FILE [--output FILE | --verify FILE]
```

| Аргумент | Описание |
| --- | --- |
| `--hmac` | Включает режим HMAC (RFC 2104) вместо обычного хеша |
| `--cmac` | Включает режим AES-128-CMAC (NIST SP 800-38B). Взаимоисключающий с `--hmac` |
| `--key` | Ключ в виде hex-строки. **Обязателен** с `--hmac`/`--cmac`. Для HMAC — **произвольной длины** (кроме пустого), для CMAC — ровно 16 байт (32 hex-символа) |
| `--algorithm` | Для HMAC — базовая хеш-функция: `sha256` (по умолчанию), `sha3-256`, `blake3`. С `--cmac` не указывается |
| `--verify FILE` | Не печатать MAC, а сравнить его со значением из `FILE`. Код возврата `0` и `[OK] HMAC verification successful` в `stdout` при совпадении; код `1` и `[ERROR] HMAC verification failed` в `stderr` иначе (для `--cmac` — `CMAC` вместо `HMAC`) |
| `--input`, `--output` | Как у обычного `dgst`; `--output` записывает MAC в файл в том же формате, что и в `stdout`. С `--verify` не совмещается |

- Формат вывода такой же, как у хешей: `MAC_VALUE  INPUT_FILE_PATH` (hex в нижнем регистре, два пробела, путь). Поэтому вывод можно сразу сохранить в файл и использовать для `--verify`.
- Файл для `--verify` разбирается гибко: берётся первое слово, пробелы, перевод строки и имя файла игнорируются, регистр hex не важен. Можно положить туда и «голое» значение MAC.
- Сравнение выполняется за постоянное время (без раннего выхода на первом несовпавшем байте), чтобы по времени ответа нельзя было подбирать MAC побайтно.
- Файл читается кусками по 8192 байта, как при хешировании: память не зависит от размера файла.
- Неверный ключ (не hex, нечётная длина, пустой, для CMAC — не 16 байт), пустой или некорректный файл `--verify` — сообщение в `stderr` и код 1.

### Примеры

```bash
# Генерация HMAC-SHA256 (вектор №1 из RFC 4231)
$ echo -n "Hi There" > message.txt
$ cryptocore dgst --algorithm sha256 --hmac --key 0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b --input message.txt
b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7  message.txt

# Сохранение HMAC в файл
$ cryptocore dgst --hmac --key 00112233445566778899aabbccddeeff --input file.txt --output file.hmac

# Проверка: файл не изменён, ключ тот же
$ cryptocore dgst --hmac --key 00112233445566778899aabbccddeeff --input file.txt --verify file.hmac
[OK] HMAC verification successful

# Файл изменён — или ключ другой
$ echo "modified content" > file.txt
$ cryptocore dgst --hmac --key 00112233445566778899aabbccddeeff --input file.txt --verify file.hmac
[ERROR] HMAC verification failed
$ echo $?
1

# Ручная проверка через diff
$ cryptocore dgst --hmac --key 00112233445566778899aabbccddeeff --input file.txt > computed.hmac
$ diff computed.hmac file.hmac

# Сверка с OpenSSL
$ openssl dgst -sha256 -mac HMAC -macopt hexkey:0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b message.txt

# AES-CMAC (пустое сообщение, пример из NIST SP 800-38B)
$ : > empty.bin
$ cryptocore dgst --cmac --key 2b7e151628aed2a6abf7158809cf4f3c --input empty.bin
bb1d6929e95937287fa37d129b756746  empty.bin
```

### Конструкция HMAC

HMAC реализован с нуля в [`src/mac/hmac.py`](src/mac/hmac.py) по RFC 2104 поверх собственных хеш-функций из [`src/hash/`](src/hash/) (SHA-256 — из спринта 4), без модулей `hmac` и `hashlib`:

```
HMAC(K, m) = H( (K' ⊕ opad) ‖ H( (K' ⊕ ipad) ‖ m ) )
```

1. **Подготовка ключа `K'`.** Если ключ длиннее блока хеш-функции `B` (64 байта для SHA-256 и BLAKE3, 136 байт — rate — для SHA3-256), он заменяется на `H(K)`. Затем ключ дополняется нулями справа до `B` байт.
2. **Внутренний хеш:** `H((K' ⊕ ipad) ‖ m)`, где `ipad` — байт `0x36`, повторённый `B` раз. Сообщение подаётся в хеш по частям через `update()`.
3. **Внешний хеш:** `H((K' ⊕ opad) ‖ inner)`, где `opad` — байт `0x5c`, повторённый `B` раз.

Длина HMAC равна длине выхода хеш-функции: 256 бит для всех трёх алгоритмов.

Программный интерфейс:

```python
from src.mac import HMAC

mac = HMAC(bytes.fromhex("0b" * 20), "sha256")
mac.compute(b"Hi There")          # 'b0344c61…' — HMAC целого сообщения, объект не меняется

stream = HMAC(key, "sha256")       # по частям, память не зависит от размера данных
for chunk in chunks:
    stream.update(chunk)
stream.hexdigest()
```

`K' ⊕ ipad` и `K' ⊕ opad` вычисляются один раз в конструкторе. Ключ должен быть `bytes`, иначе возникает `TypeError`; неизвестное имя хеш-функции даёт `ValueError`.

### Свойства безопасности HMAC

- **Стойкость к подделке.** Без ключа нельзя вычислить корректный MAC ни для нового сообщения, ни для изменённого — даже зная MAC многих других сообщений. Доказательство (Bellare, 2006) требует лишь, чтобы функция сжатия была псевдослучайной; стойкость к коллизиям для HMAC не нужна.
- **Защита от атаки удлинения сообщения.** Наивный `SHA256(key ‖ m)` подделывается: по нему вычисляется MAC для `m ‖ padding ‖ x` без знания ключа. В HMAC результат внутреннего хеша ещё раз хешируется с другим ключом (`opad`), поэтому внутреннее состояние наружу не выходит.
- **Разные `ipad` и `opad`** делают внутренний и внешний ключи различными (отличаются в каждом байте), поэтому две ступени независимы.
- **Длина ключа.** Рекомендуется ключ не короче выхода хеша (32 байта для SHA-256) из CSPRNG: стойкость к перебору — `min(8·len(K), 256)` бит. Ключи длиннее блока хешируются до 32 байт, поэтому длиннее 64 байт делать смысла нет.
- **Особенность дополнения нулями.** Ключи `K` и `K ‖ 00` (короче блока) дают один и тот же HMAC — это свойство RFC 2104. При ключах фиксированной длины оно не мешает.
- MAC не обеспечивает конфиденциальности (файл не шифруется) и не защищает от повтора старого сообщения вместе со старым MAC.

### AES-CMAC (бонус)

[`src/mac/cmac.py`](src/mac/cmac.py) — AES-128-CMAC по NIST SP 800-38B (он же OMAC1, RFC 4493) с нуля поверх примитива AES из [`src/modes/common.py`](src/modes/common.py):

1. **Подключи.** `L = AES_K(0¹²⁸)`, `K1 = L·x`, `K2 = K1·x` в GF(2¹²⁸): сдвиг влево на бит и, если старший бит был 1, XOR с `R = 0x…87`.
2. **CBC-MAC.** Сообщение разбивается на 16-байтные блоки и шифруется в CBC с нулевым IV; промежуточные блоки не выводятся.
3. **Последний блок.** Полный — XOR с `K1`; неполный или пустое сообщение — дополнение `10…0` и XOR с `K2`. MAC — результат шифрования последнего блока (128 бит).

Финальный XOR с подключом устраняет уязвимость обычного CBC-MAC к сообщениям переменной длины (по MAC двух сообщений нельзя собрать MAC их склейки), а разные `K1`/`K2` различают сообщения «с дополнением» и «без». Для AES-128 стойкость к подделке — до 2⁶⁴ сообщений на одном ключе (граница дней рождения для 128-битного блока).

## Примеры использования

```bash
# Шифрование в CBC (IV генерируется и печатается, а также записывается в начало файла)
cryptocore --algorithm aes --mode cbc --encrypt \
    --key 000102030405060708090a0b0c0d0e0f \
    --input plaintext.txt --output ciphertext.bin

# Расшифрование: IV читается из первых 16 байт ciphertext.bin
cryptocore --algorithm aes --mode cbc --decrypt \
    --key 000102030405060708090a0b0c0d0e0f \
    --input ciphertext.bin --output decrypted.txt

# Расшифрование с явным IV (файл содержит только шифртекст, без IV)
cryptocore --algorithm aes --mode ctr --decrypt \
    --key 000102030405060708090a0b0c0d0e0f \
    --iv AABBCCDDEEFF00112233445566778899 \
    --input openssl_cipher.bin --output decrypted.txt

# ECB (как в спринте 1, без IV)
cryptocore --algorithm aes --mode ecb --encrypt \
    --key 000102030405060708090a0b0c0d0e0f \
    --input plaintext.txt --output ciphertext.bin

# GCM: шифрование и расшифрование с AAD
cryptocore --algorithm aes --mode gcm --encrypt \
    --key 2b7e151628aed2a6abf7158809cf4f3c \
    --input plaintext.txt --output ciphertext.bin --aad aabbccddeeff
cryptocore --algorithm aes --mode gcm --decrypt \
    --key 2b7e151628aed2a6abf7158809cf4f3c \
    --input ciphertext.bin --output decrypted.txt --aad aabbccddeeff
```

## Проверка полного цикла (encrypt → decrypt)

```bash
for MODE in ecb cbc cfb ofb ctr; do
    cryptocore --algorithm aes --mode $MODE --encrypt \
        --key 000102030405060708090a0b0c0d0e0f \
        --input original_file.txt --output ciphertext.bin
    cryptocore --algorithm aes --mode $MODE --decrypt \
        --key 000102030405060708090a0b0c0d0e0f \
        --input ciphertext.bin --output decrypted_file.txt
    diff original_file.txt decrypted_file.txt && echo "$MODE: OK, файлы идентичны"
done
```

## Тесты

```bash
python3 -m unittest discover -s tests
```

- `tests/test_ecb.py` — режим ECB и PKCS#7;
- `tests/test_modes.py` — CBC/CFB/OFB/CTR: официальные тестовые векторы NIST SP 800-38A, полный цикл на данных разной длины (0, 1, 15, 16, 17, … байт), сверка с эталонной реализацией, переполнение счётчика CTR;
- `tests/test_cli.py` — CLI: полный цикл через файлы, формат `<IV><шифртекст>`, запрет `--iv` при шифровании, слишком короткий файл, генерация ключа без `--key` и последующее расшифрование, обязательный `--key` при расшифровании, предупреждение о слабом ключе, а также совместимость с OpenSSL в обе стороны (пропускается, если `openssl` не установлен);
- `tests/test_csprng.py` — CSPRNG: уникальность 1000 ключей по 16 байт, средний вес Хэмминга (~50% единичных битов), равномерность байтов (хи-квадрат), обработка ошибок ОС и некорректных аргументов, отсутствие модуля `random`, распознавание слабых ключей;
- `tests/test_hash.py` — хеш-функции: векторы NIST (FIPS 180-4, FIPS 202) и официальные векторы BLAKE3, сверка с эталоном на всех длинах вокруг границ блоков, padding SHA-256, обработка по частям, постоянная память, лавинный эффект;
- `tests/test_dgst_cli.py` — команда `dgst`: формат вывода, побайтовое совпадение с `sha256sum`/`shasum`, совместимость с системными утилитами, пустой файл, `stdin`, `--output`, запрет аргументов шифрования (кроме `--key` с `--hmac`), ошибки ввода-вывода. Тест на файле больше 1 ГБ включается переменной `CRYPTOCORE_LARGE_TEST=1` (≈ 40 минут);
- `tests/test_mac.py` — HMAC: векторы RFC 4231 (случаи 1–4), ключи разной длины, пустое сообщение, потоковая обработка, CLI `--hmac`/`--cmac`, `--verify` и обнаружение подмены файла/ключа; AES-CMAC: векторы NIST SP 800-38B;
- `tests/test_gcm.py` — GCM: векторы NIST SP 800-38D (случаи 1–4, разные длины AAD и сообщения), сверка с эталонной реализацией, полный цикл, подмена AAD/шифртекста/тега, уникальность 1000 nonce, AAD в кусках, CLI и отсутствие выходного файла при отказе;
- `tests/test_aead.py` — Encrypt-then-MAC: полный цикл, независимые ключи, подмена AAD/шифртекста/тега, проверка тега до расшифрования.

Сравнение скорости с системными утилитами: `python3 -m tests.bench_hash`. Подробности — в [TESTING.md](TESTING.md).

## Статистические тесты NIST STS

CSPRNG проверен официальным набором [NIST Statistical Test Suite 2.1.2](https://csrc.nist.gov/projects/random-bit-generation/documentation-and-software): все 15 тестов на 100 последовательностях по 1 000 000 бит. Результат — **все 15 тестов пройдены, 186 из 188 подтестов**. Два отказа — единичные шаблоны NonOverlappingTemplate (95/100 при пороге 96/100); это статистически ожидаемо, контрольный прогон на других данных дал 188/188. Подробности и таблица результатов — в [TESTING.md](TESTING.md), полный отчёт — в [docs/nist_sts/finalAnalysisReport.txt](docs/nist_sts/finalAnalysisReport.txt).

Повторить прогон одной командой (нужны `curl`, `unzip`, C-компилятор и `make`; занимает ~3–5 минут):

```bash
bash tests/run_nist_sts.sh
```

Скрипт скачивает и собирает NIST STS в папку `nist_sts/`, генерирует 12,5 МБ данных через `generate_random_bytes`, запускает все 15 тестов и сохраняет отчёт в `docs/nist_sts/finalAnalysisReport.txt`. Только сгенерировать данные можно так:

```bash
python3 -m tests.generate_nist_data nist_test_data.bin 12500000
```

## Тесты совместимости с OpenSSL

Готовый сценарий проверяет все четыре режима в обе стороны (CryptoCore → OpenSSL и OpenSSL → CryptoCore) на файле длиной 1000 байт (не кратной 16):

```bash
bash tests/openssl_compat.sh
# или с установленной командой:
CRYPTOCORE=cryptocore bash tests/openssl_compat.sh
```

Ожидаемый вывод:

```
[OK]   cbc: CryptoCore -> OpenSSL
[OK]   cbc: OpenSSL -> CryptoCore
[OK]   cfb: CryptoCore -> OpenSSL
[OK]   cfb: OpenSSL -> CryptoCore
[OK]   ofb: CryptoCore -> OpenSSL
[OK]   ofb: OpenSSL -> CryptoCore
[OK]   ctr: CryptoCore -> OpenSSL
[OK]   ctr: OpenSSL -> CryptoCore
```

Те же проверки вручную (подставьте `cbc`, `cfb`, `ofb` или `ctr` вместо `MODE`):

```bash
MODE=cbc
KEY=2b7e151628aed2a6abf7158809cf4f3c

# 1. Шифрование CryptoCore -> расшифрование OpenSSL
cryptocore --algorithm aes --mode $MODE --encrypt --key $KEY --input plain.txt --output cipher.bin
dd if=cipher.bin of=iv.bin bs=16 count=1                # первые 16 байт — IV
dd if=cipher.bin of=ciphertext_only.bin bs=16 skip=1    # остальное — шифртекст
openssl enc -aes-128-$MODE -d -K $KEY -iv $(xxd -p iv.bin | tr -d '\n') \
    -in ciphertext_only.bin -out decrypted.txt
diff plain.txt decrypted.txt && echo OK

# 2. Шифрование OpenSSL -> расшифрование CryptoCore
openssl enc -aes-128-$MODE -K $KEY -iv AABBCCDDEEFF00112233445566778899 \
    -in plain.txt -out openssl_cipher.bin
cryptocore --algorithm aes --mode $MODE --decrypt --key $KEY \
    --iv AABBCCDDEEFF00112233445566778899 \
    --input openssl_cipher.bin --output decrypted.txt
diff plain.txt decrypted.txt && echo OK
```

`openssl enc -aes-128-cfb` использует CFB с сегментом 128 бит, а `-aes-128-ctr` — 128-битный big-endian счётчик, поэтому результаты совпадают с CryptoCore байт в байт.

GCM через `openssl enc` проверить нельзя: утилита `enc` не поддерживает AEAD-шифры (`AEAD ciphers not supported`). Поэтому GCM сверяется с эталонной реализацией AES-GCM из `pycryptodome` и проходит официальные векторы NIST SP 800-38D — см. `tests/test_gcm.py`.

## Структура проекта

```
CryptoCore/
├── src/
│   ├── cli_parser.py     # разбор и валидация аргументов, ключ/IV, выбор режима, команда dgst (хеш, HMAC, CMAC)
│   ├── csprng.py         # CSPRNG: generate_random_bytes (os.urandom)
│   ├── file_io.py        # чтение/запись файлов (в т. ч. по частям), обработка ошибок ввода-вывода
│   ├── aead/
│   │   ├── __init__.py   # AuthenticationError, Encrypt-then-MAC
│   │   ├── errors.py     # ошибка проверки подлинности
│   │   └── etm.py        # Encrypt-then-MAC: CTR + HMAC, KDF на HMAC-SHA256
│   ├── mac/
│   │   ├── __init__.py   # сравнение MAC за постоянное время
│   │   ├── hmac.py       # HMAC (RFC 2104)
│   │   └── cmac.py       # AES-128-CMAC (NIST SP 800-38B)
│   ├── hash/
│   │   ├── common.py     # общий интерфейс хеш-функций
│   │   ├── sha256.py     # SHA-256 (FIPS 180-4)
│   │   ├── sha3_256.py   # SHA3-256 (FIPS 202, Keccak)
│   │   └── blake3.py     # BLAKE3
│   └── modes/
│       ├── common.py     # примитив AES, PKCS#7, разбиение на блоки, XOR
│       ├── ecb.py        # ECB (+ PKCS#7)
│       ├── cbc.py        # CBC (+ PKCS#7)
│       ├── cfb.py        # CFB-128 (потоковый)
│       ├── ofb.py        # OFB (потоковый)
│       ├── ctr.py        # CTR (потоковый)
│       └── gcm.py        # AES-128-GCM: GHASH, GF(2^128), тег
├── tests/
│   ├── test_ecb.py
│   ├── test_modes.py
│   ├── test_cli.py
│   ├── test_csprng.py
│   ├── test_hash.py
│   ├── test_dgst_cli.py
│   ├── test_mac.py
│   ├── test_gcm.py
│   ├── test_aead.py
│   ├── bench_hash.py           # TEST-6: скорость против системных утилит
│   ├── openssl_compat.sh
│   ├── generate_nist_data.py   # данные для NIST STS
│   └── run_nist_sts.sh         # полный прогон NIST STS
├── requirements.txt
├── setup.py
├── README.md
└── TESTING.md
```
