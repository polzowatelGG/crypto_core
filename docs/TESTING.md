# Тестирование CryptoCore

- [Спринт 3 — CSPRNG](#спринт-3--csprng)
- [Спринт 4 — хеш-функции](#спринт-4--хеш-функции)
- [Спринт 5 — HMAC и AES-CMAC](#спринт-5--hmac-и-aes-cmac)
- [Спринт 6 — AEAD: GCM и Encrypt-then-MAC](#спринт-6--aead-gcm-и-encrypt-then-mac)
- [Спринт 7 — PBKDF2 и иерархия ключей](#спринт-7--pbkdf2-и-иерархия-ключей)
- [Спринт 8 — финальный набор тестов](#спринт-8--финальный-набор-тестов)

# Спринт 3 — CSPRNG

## 1. Автоматические тесты

```bash
python3 -m unittest discover -s tests
```

| Требование | Тест | Что проверяется |
| --- | --- | --- |
| TEST-1 | `tests/integration/test_cli.py::TestKeyGeneration` | шифрование без `--key` во всех 5 режимах → ключ выведен ровно один раз, 16 байт, не записан в файл → расшифрование этим ключом восстанавливает исходный файл |
| TEST-2 | `tests/unit/test_csprng.py::test_key_uniqueness` | 1000 вызовов `generate_random_bytes(16)` → 1000 уникальных ключей |
| TEST-4 | `tests/unit/test_csprng.py::test_hamming_weight` | доля единичных битов в 128 000 битах лежит в 0.49–0.51 (≈ 7σ от 0.5) |
| — | `tests/unit/test_csprng.py::test_byte_distribution` | хи-квадрат по 256 значениям байта на 256 000 байтах |
| RNG-4 | `tests/unit/test_csprng.py::test_does_not_use_random_module` | модуль `random` не импортируется |
| RNG-6 | `tests/unit/test_csprng.py::test_os_failure_is_reported` | сбой `os.urandom` (`OSError`, `NotImplementedError`) → понятная `CSPRNGError` |
| TEST-5 | `tests/integration/test_cli.py::TestOpenSSLCompatibility`, `tests/openssl_compat.sh` | совместимость с OpenSSL из Спринта 2 (с явным `--key`) |

## 2. NIST Statistical Test Suite (TEST-3)

### Процедура

Используется официальная C-реализация [NIST STS 2.1.2](https://csrc.nist.gov/projects/random-bit-generation/documentation-and-software) (SP 800-22 Rev. 1a). Весь прогон автоматизирован:

```bash
bash tests/run_nist_sts.sh
```

Шаги скрипта:

1. Скачать `sts-2_1_2.zip` с сайта NIST и собрать `assess` (`make`) в папке `nist_sts/` (она в `.gitignore`).
2. Сгенерировать **12 500 000 байт = 100 последовательностей × 1 000 000 бит** через `generate_random_bytes` (`tests/generate_nist_data.py`, порциями по 4096 байт).
3. Запустить `./assess 1000000` и ответить на интерактивные вопросы:
   `0` (входной файл) → путь к файлу → `1` (все 15 тестов) → `0` (параметры по умолчанию) → `100` (число последовательностей) → `1` (двоичный формат).
4. Скопировать `experiments/AlgorithmTesting/finalAnalysisReport.txt` в [`nist_sts/finalAnalysisReport.txt`](nist_sts/finalAnalysisReport.txt).

Примечание: `assess` читает путь к файлу через `scanf("%s")` и обрывает его на пробеле, поэтому скрипт кладёт данные внутрь папки STS и передаёт относительный путь.

### Критерии прохождения (из отчёта NIST STS)

Для каждого подтеста проверяются два условия:

- **доля прошедших последовательностей** (p-value ≥ 0.01): не меньше 96/100; для Random Excursions (Variant) — не меньше 62/66 (в этих тестах участвуют только последовательности с достаточным числом циклов);
- **равномерность p-value** по 10 интервалам: P-VALUE ≥ 0.0001.

Непрошедший подтест помечается в отчёте звёздочкой `*`.

### Результаты

Прогон 29.09.2026, macOS (arm64), Python 3.14, NIST STS 2.1.2. Полный отчёт — [`nist_sts/finalAnalysisReport.txt`](nist_sts/finalAnalysisReport.txt).

| № | Тест | Подтестов | Прошло | Мин. P-VALUE (равномерность) | Мин. доля |
| --- | --- | --- | --- | --- | --- |
| 1 | Frequency (Monobit) | 1 | 1/1 | 0.935716 | 100/100 |
| 2 | BlockFrequency | 1 | 1/1 | 0.401199 | 98/100 |
| 3 | CumulativeSums | 2 | 2/2 | 0.554420 | 99/100 |
| 4 | Runs | 1 | 1/1 | 0.883171 | 98/100 |
| 5 | LongestRun | 1 | 1/1 | 0.534146 | 100/100 |
| 6 | Rank | 1 | 1/1 | 0.474986 | 99/100 |
| 7 | FFT (Discrete Fourier Transform) | 1 | 1/1 | 0.991468 | 99/100 |
| 8 | NonOverlappingTemplate | 148 | **146/148** | 0.008879 | 95/100 |
| 9 | OverlappingTemplate | 1 | 1/1 | 0.334538 | 98/100 |
| 10 | Universal (Maurer) | 1 | 1/1 | 0.883171 | 100/100 |
| 11 | ApproximateEntropy | 1 | 1/1 | 0.554420 | 100/100 |
| 12 | RandomExcursions | 8 | 8/8 | 0.035174 | 65/66 |
| 13 | RandomExcursionsVariant | 18 | 18/18 | 0.028181 | 65/66 |
| 14 | Serial | 2 | 2/2 | 0.699313 | 97/100 |
| 15 | LinearComplexity | 1 | 1/1 | 0.883171 | 100/100 |
| | **Итого** | **188** | **186/188** | | |

### Анализ

- **Все 15 тестов пройдены.** Из 188 подтестов прошли 186. Условие равномерности p-value (P-VALUE ≥ 0.0001) выполнено во **всех** 188 подтестах.
- Два непрошедших подтеста — это два шаблона из 148 в NonOverlappingTemplate. В каждом из них 95/100 последовательностей при пороге 96/100, то есть не хватило одной последовательности. P-value равномерности у них нормальные: 0.096578 и 0.911413.
- Для идеального генератора такое ожидаемо. Вероятность, что конкретный подтест даст ≤ 95/100, равна P(Bin(100, 0.01) ≥ 5) ≈ 0.0034. На 148 шаблонов это в среднем ≈ 0.5 «провала» за прогон, а два и более случаются примерно в 9% прогонов. Документация NIST (SP 800-22, раздел 4.2) прямо указывает, что при большом числе подтестов несколько отказов — нормальное статистическое явление. Признаком дефекта генератора были бы массовые провалы или провал одного и того же теста на разных данных.
- Контрольный прогон на другом, независимо сгенерированном файле того же размера дал **188/188** без единого провала: отказы не воспроизводятся и привязаны к конкретной выборке, а не к генератору.

**Вывод:** выход `generate_random_bytes` (системный CSPRNG через `os.urandom`) статистически неотличим от случайного по всем 15 тестам NIST SP 800-22.

# Спринт 4 — хеш-функции

## 1. Автоматические тесты

```bash
python3 -m unittest tests.unit.test_hash tests.integration.test_dgst_cli
```

| Требование | Тест | Что проверяется |
| --- | --- | --- |
| TEST-1 | `test_hash.py::TestKnownAnswers` | векторы NIST для SHA-256 (FIPS 180-4) и SHA3-256 (FIPS 202): пустая строка, `abc`, 448- и 896-битные сообщения, миллион `a`; 16 официальных векторов BLAKE3 (0 … 16384 байт) |
| TEST-1 | `test_hash.py::TestAgainstReference` | 406 длин: 0–299, 1000–1099 и границы чанков BLAKE3, на случайных данных. Каждая длина сверяется с `hashlib.sha256` / `hashlib.sha3_256` / пакетом `blake3`, так что покрыты все случаи padding (55/56 байт для SHA-256, 135/136 для SHA3-256) |
| TEST-1 | `test_dgst_cli.py::test_spec_examples_via_stdin` | примеры команд из ТЗ (`echo -n "abc" \| cryptocore dgst ... --input -`) |
| TEST-2 | `test_dgst_cli.py::test_empty_file`, `test_empty_file_all_algorithms` | пустой файл: `e3b0c442…b855` для SHA-256, совпадение с системной утилитой для всех алгоритмов |
| TEST-3 | `test_dgst_cli.py::test_matches_system_tools`, `test_byte_identical_to_sha256sum` | хеш совпадает с `sha256sum`/`shasum -a 256`, `sha3sum -a 256`/`openssl dgst -sha3-256`, `b3sum`/пакетом `blake3`; вывод SHA-256 совпадает с `sha256sum` побайтно (`diff` пуст) |
| TEST-4 | `test_dgst_cli.py::TestLargeFile` | файл 1 ГБ + 1 МБ, сверка с системной утилитой; включается `CRYPTOCORE_LARGE_TEST=1`, см. ниже |
| TEST-5 | `test_hash.py::TestAvalanche` | пример из ТЗ (`Hello, world!` → `Hello, world?`), инверсия одного бита, а также поочерёдная инверсия каждого из 512 бит блока: в среднем меняется 126–130 бит из 256, минимум > 80 |
| HASH-1 | `test_hash.py::TestSHA256Padding` | структура padding для длин 0–199 (бит `1`, нули, 64-битная длина), граница 55/56 байт, ограничение длины сообщения 2^64 бит |
| HASH-4, HASH-5, IO-2 | `test_hash.py::TestStreaming`, `TestConstantMemory`, `test_dgst_cli.py::TestChunkedReading` | `update()` кусками по 1–4096 байт даёт тот же хеш; `digest()` не портит состояние; при 8-кратном росте файла пиковая память (`tracemalloc`) не растёт; файл читается кусками ≤ 8192 байт |
| HASH-6 | `test_hash.py::test_lowercase_hex` | 64 hex-символа в нижнем регистре |
| CLI-3 | `test_dgst_cli.py::test_encryption_arguments_rejected`, `test_help_does_not_mention_encryption_options` | `--key`, `--iv`, `--mode`, `--encrypt`, `--decrypt` (и в форме `--key=…`) отклоняются |
| CLI-4, CLI-5, IO-3 | `test_dgst_cli.py::TestDgstOutput`, `TestDgstOutputFile` | формат `HASH  PATH`, `--output` пишет те же байты, что и `stdout`, независимо от кодировки терминала |
| IO-4 | `test_dgst_cli.py::test_file_errors`, `test_output_write_errors` | нет файла, каталог, несуществующий каталог для `--output` — понятное сообщение, код 1 |

`TestLargeFile` пропускается по умолчанию; эталон BLAKE3 нужен только для части проверок (`pip install blake3`), без него они пропускаются.

## 2. Тест больших файлов (TEST-4)

```bash
CRYPTOCORE_LARGE_TEST=1 python3 -m unittest -v tests.integration.test_dgst_cli.TestLargeFile
```

Тест создаёт файл из 1025 МБ случайных данных (1 ГБ + 1 МБ), считает SHA-256 через `cryptocore dgst` и сравнивает с `sha256sum`/`shasum -a 256`.

**Результат** (19.10.2026, Apple M1, Python 3.14.8): тест пройден, `Ran 1 test in 2486.949s — OK`. Хеш файла размером 1 074 790 400 байт совпал с `shasum -a 256`. Это ≈ 41 минута, то есть ≈ 0,41 МБ/с — та же скорость, что и на маленьких файлах (см. TEST-6): блочная обработка не деградирует с ростом размера. Файл читается кусками по 8 КБ, поэтому памяти нужно столько же, сколько для файла в 64 КБ (см. `TestConstantMemory`).

## 3. Производительность (TEST-6)

```bash
python3 -m tests.bench_hash                 # размеры по умолчанию: 1 КБ, 64 КБ, 1 МБ, 10 МБ
python3 -m tests.bench_hash 1048576         # свои размеры в байтах
```

Время — полный запуск команды (включая старт интерпретатора Python), файл случайных данных. Прогон 19.10.2026, Apple M1, macOS, Python 3.14.8.

| Алгоритм | Размер | CryptoCore, с | МБ/с | Системная утилита | Утилита, с | Во сколько раз медленнее |
| --- | --- | --- | --- | --- | --- | --- |
| sha256 | 1 КБ | 0.084 | 0.01 | `shasum -a 256` | 0.034 | 2× |
| sha3-256 | 1 КБ | 0.079 | 0.01 | `openssl dgst -sha3-256 -r` | 0.007 | 11× |
| blake3 | 1 КБ | 0.079 | 0.01 | нет в системе | — | — |
| sha256 | 64 КБ | 0.254 | 0.25 | `shasum -a 256` | 0.022 | 12× |
| sha3-256 | 64 КБ | 0.279 | 0.22 | `openssl dgst -sha3-256 -r` | 0.010 | 27× |
| blake3 | 64 КБ | 0.175 | 0.36 | нет в системе | — | — |
| sha256 | 1 МБ | 3.029 | 0.33 | `shasum -a 256` | 0.029 | 105× |
| sha3-256 | 1 МБ | 3.067 | 0.33 | `openssl dgst -sha3-256 -r` | 0.009 | 338× |
| blake3 | 1 МБ | 1.654 | 0.60 | нет в системе | — | — |
| sha256 | 10 МБ | 31.217 | 0.32 | `shasum -a 256` | 0.109 | 286× |
| sha3-256 | 10 МБ | 30.305 | 0.33 | `openssl dgst -sha3-256 -r` | 0.044 | 688× |
| blake3 | 10 МБ | 18.733 | 0.53 | нет в системе | — | — |

### Анализ

- На маленьких файлах время определяется запуском Python (~0,08 с), а не хешированием, поэтому разница всего в 2–11 раз.
- На больших файлах скорость выходит на постоянный уровень: **≈ 0,33 МБ/с** для SHA-256 и SHA3-256 и **≈ 0,55 МБ/с** для BLAKE3. Время растёт линейно с размером (1 МБ → 3 с, 10 МБ → 30 с), что подтверждает потоковую обработку без накладных расходов на размер.
- Системные утилиты быстрее в 300–700 раз: их ядро написано на C (`shasum` — Perl-обёртка над C-модулем Digest::SHA, OpenSSL — оптимизированный C/ассемблер под ARMv8), а наша реализация выполняет каждую 32/64-битную операцию как операцию над объектами Python `int` с маскированием.
- BLAKE3 быстрее остальных в 1,6–1,8 раза: 7 раундов вместо 64 (SHA-256) и 24 (Keccak), только сложения, XOR и циклические сдвиги 32-битных слов.
- Для учебной реализации скорость приемлема: она нужна для понимания алгоритмов, а не для промышленного применения. Ускорить можно переносом функции сжатия в C-расширение.

# Спринт 5 — HMAC и AES-CMAC

## 1. Автоматические тесты

```bash
python3 -m unittest -v tests.unit.test_mac tests.integration.test_mac_cli
```

| Требование | Тест | Что проверяется |
| --- | --- | --- |
| TEST-1 | `tests/unit/test_mac.py::TestHMACVectors::test_rfc_4231_cases_1_4` | HMAC-SHA256 на векторах RFC 4231, случаи 1–4 |
| TEST-2 | `tests/integration/test_mac_cli.py::TestMACCLI::test_verify_success` | `--verify` принимает MAC, сгенерированный самим инструментом |
| TEST-3 | `tests/integration/test_mac_cli.py::TestMACCLI::test_verify_detects_file_tamper` | изменение одного байта файла → код 1, `[ERROR] HMAC verification failed` |
| TEST-4 | `tests/integration/test_mac_cli.py::TestMACCLI::test_verify_detects_wrong_key` | проверка с другим ключом → отказ |
| TEST-5 | `tests/unit/test_mac.py::TestHMACVectors::test_key_sizes` | ключи 1, 16, 63, 64, 65 и 100 байт; сверка со стандартным `hmac` |
| TEST-6 | `tests/unit/test_mac.py::TestHMACVectors::test_empty_message`, `TestMACCLI::test_empty_file` | HMAC пустого сообщения и пустого файла |
| TEST-7 | `tests/unit/test_mac.py::TestHMACVectors::test_constant_memory` | 1 МБ подаётся кусками по 4 КБ; пиковая память < 2 МБ, результат совпадает с `hmac` |
| TEST-8 (бонус) | `tests/unit/test_mac.py::TestCMACVectors::test_nist_vectors` | AES-CMAC на векторах NIST SP 800-38B, примеры 1–4 |
| MAC-2, MAC-4 | `test_key_sizes` | ключи короче, равные и длиннее блока 64 байта |
| MAC-5, IO-1 | `test_streaming_equals_one_shot`, `test_constant_memory` | потоковый `update()` даёт тот же MAC; память не растёт |
| CLI-3, CLI-4, IO-2 | `TestMACCLI` | формат `MAC  FILE`, `--verify` с «голым» значением и лишними пробелами |
| CLI-5 | `TestMACCLI::test_cmac_cli` | флаг `--cmac` и 128-битный результат |

## 2. Результаты

- Все 15 тестов MAC (`tests/unit/test_mac.py` + `tests/integration/test_mac_cli.py`) проходят.
- HMAC реализован по RFC 2104 поверх собственного SHA-256; AES-CMAC — по NIST SP 800-38B поверх AES-128 из `src/modes/common.py`.
- При проверке MAC используется сравнение за постоянное время (`constant_time_equal`), без раннего выхода на первом несовпавшем байте.

# Спринт 6 — AEAD: GCM и Encrypt-then-MAC

## 1. Автоматические тесты

```bash
python3 -m unittest -v tests.unit.test_gcm tests.unit.test_aead tests.integration.test_gcm_cli
```

| Требование | Тест | Что проверяется |
| --- | --- | --- |
| TEST-1 | `tests/unit/test_gcm.py::TestGCMNIST::test_nist_vectors` | векторы NIST SP 800-38D, случаи 1–4: пустое сообщение, один блок, 64 байта, AAD 20 байт, неполный последний блок |
| TEST-2 | `TestGCMSecurity::test_round_trip`, `TestGCMCLI::test_round_trip_with_aad`, `test_round_trip_empty_aad` | AES-GCM шифрование → расшифрование с тем же AAD |
| TEST-3 | `TestGCMSecurity::test_wrong_aad`, `TestGCMCLI::test_wrong_aad_no_output` | неверный AAD → `AuthenticationError`, код 1, выходной файл не создан |
| TEST-4 | `TestGCMSecurity::test_ciphertext_tamper`, `test_tag_tamper`, `TestGCMCLI::test_ciphertext_tamper_no_output`, `test_tag_tamper_no_output` | изменение бита в шифртексте или теге → отказ без открытого текста |
| TEST-5 | `TestGCMSecurity::test_nonce_unique`, `TestGCMCLI::test_nonce_is_random` | 1000 шифрований → 1000 уникальных 12-байтных nonce |
| TEST-6 | `TestGCMSecurity::test_round_trip` (AAD = 0 байт), `TestGCMCLI::test_round_trip_empty_aad` | пустой AAD |
| TEST-7 | `TestGCMSecurity::test_large_aad_in_chunks` | 1 МБ AAD подаётся генератором кусков по 8 КБ; пиковая память < 2 МБ |
| TEST-8 | `TestGCMNIST::test_reference_compatibility` | совпадение с AES-GCM из `pycryptodome`; `openssl enc` не поддерживает AEAD |
| TEST-9 | `test_aead.py::TestEncryptThenMAC` | Encrypt-then-MAC: полный цикл, подмена AAD/шифртекста/тега, неверный master key, проверка тега до расшифрования |
| AEAD-1 | `test_aead.py::test_keys_are_separate` | `K_e` и `K_m` выводятся из master key разными метками HMAC и различаются |
| AEAD-3 | `test_nist_vectors` | GHASH и умножение в GF(2¹²⁸) по SP 800-38D |
| AEAD-4 | `test_non_96_bit_nonce` | nonce длиной 8, 16 и 32 байта через GHASH; сверка с `pycryptodome` |
| AEAD-5, IO-1 | `TestGCMCLI::test_round_trip_with_aad` | длина файла `12 + len(P) + 16`; формат `nonce ∥ C ∥ tag` |
| AEAD-6, IO-3 | `test_wrong_aad_no_output`, `test_ciphertext_tamper_no_output` | тег проверяется до расшифрования; при отказе выходной файл не появляется |
| CLI-2 | `TestGCMCLI::test_aad_rejected_for_other_modes`, `test_invalid_aad_hex` | `--aad` только для GCM, hex-формат проверяется |
| CLI-3, CLI-4 | `test_iv_rejected_on_gcm_encrypt`, `test_explicit_nonce`, `test_wrong_nonce_length` | nonce генерируется при шифровании; при расшифровании читается из файла или `--iv` (12 байт) |

## 2. Результаты

- Все 24 теста GCM (`tests/unit/test_gcm.py` + `tests/integration/test_gcm_cli.py`) и 10 тестов `tests/unit/test_aead.py` проходят.
- GCM совпадает с векторами NIST SP 800-38D (теги `58e2fcce…`, `ab6e47d4…`, `4d5c2af3…`, `5bc94fbc…`) и с эталонной реализацией `pycryptodome`.
- При неверном AAD, изменённом шифртексте или теге CLI завершается с кодом 1, печатает `[ERROR] Аутентификация не пройдена: …` и не создаёт выходной файл.
- `openssl enc` не поддерживает AEAD-шифры, поэтому TEST-8 проверяется через `pycryptodome`, а не через OpenSSL CLI.

# Спринт 7 — PBKDF2 и иерархия ключей

## 1. Автоматические тесты

```bash
python3 -m unittest -v tests.unit.test_kdf tests.integration.test_derive_cli tests.integration.test_kdf_openssl
```

| Требование | Тест | Что проверяется |
| --- | --- | --- |
| TEST-1 | `tests/unit/test_kdf.py::TestPBKDF2Vectors::test_known_vectors` | вектор RFC 7914 для PBKDF2-HMAC-SHA256 (`passwd`/`salt`, 1 итерация, 64 байта) и SHA256-векторы `password`/`salt` для 1, 2 и 4096 итераций |
| TEST-1 | `tests/unit/test_kdf.py::TestPBKDF2Vectors::test_matches_hashlib` | сверка с `hashlib.pbkdf2_hmac("sha256", …)` на длинах 1, 16, 20, 31, 32, 33, 64, 100 |
| TEST-2 | `tests/unit/test_kdf.py::TestPBKDF2Vectors::test_deterministic` | одинаковые параметры → одинаковый ключ |
| TEST-3 | `tests/unit/test_kdf.py::TestPBKDF2Vectors::test_lengths_1_to_100` | длины ключа 1–100 байт |
| TEST-4 | `tests/integration/test_kdf_openssl.py::TestOpenSSLCompatibility::test_matches_openssl` | совпадение с `openssl kdf … PBKDF2` (`digest:SHA256`, `hexsalt`) |
| TEST-5 | `tests/unit/test_kdf.py::TestKeyHierarchy::test_deterministic` | `derive_key` детерминирована |
| TEST-6 | `tests/unit/test_kdf.py::TestKeyHierarchy::test_context_separation` | контексты `encryption`, `authentication`, `signing`, `backup` дают разные ключи |
| TEST-7 | `tests/integration/test_derive_cli.py::TestDeriveCLI::test_generated_salt`, `test_generated_salts_are_unique` | случайный salt 16 байт; 1000 генераций без дубликатов |
| KDF-3 | `test_arbitrary_password_and_salt` | пустые, длинные и бинарные пароли/salt |
| KDF-4 | `test_lengths_1_to_100`, `test_matches_hashlib` | результат строго запрошенной длины |
| KDF-5 | `TestKeyHierarchy::test_lengths` | иерархия ключей на длины 1–100 |
| CLI-2, CLI-3 | `TestDeriveCLI::test_output_format`, `test_generated_salt` | формат `KEY_HEX  SALT_HEX`, параметры по умолчанию |
| CLI-4, IO-3 | `TestDeriveCLI::test_output_file_contains_raw_key` | `--output` пишет сырые байты, salt в файл не попадает |
| IO-2 | `test_output_format`, `test_invalid_arguments` | salt читается как hex; неверный hex отклоняется |

## 2. О векторах RFC 6070

В RFC 6070 опубликованы векторы PBKDF2 с **HMAC-SHA1**; приведённые в ТЗ значения `0c60c80f…` относятся к SHA1. Требование KDF-1 предписывает **PBKDF2-HMAC-SHA256**, поэтому реализация и тесты используют SHA256-векторы RFC 7914 и сверку с `hashlib`/OpenSSL. Это расхождение самого ТЗ, а не реализации.

Для OpenSSL важно явно указать digest и hex-salt:

```bash
openssl kdf -keylen 32 \
    -kdfopt pass:test -kdfopt hexsalt:1234567890abcdef \
    -kdfopt iter:1000 -kdfopt digest:SHA256 PBKDF2
```

Без `digest:SHA256` OpenSSL использует SHA1, а `salt:` трактует значение как ASCII, поэтому команда из ТЗ без этих опций даёт другой результат.

## 3. Результаты

- Все 18 тестов KDF (`tests/unit/test_kdf.py` + `tests/integration/test_derive_cli.py` + `tests/integration/test_kdf_openssl.py`) проходят.
- PBKDF2 совпадает с `hashlib` и OpenSSL; иерархия ключей детерминирована и разделяет контексты.
- Скорость PBKDF2 (Apple M1, Python 3.14, чистая Python-реализация HMAC/SHA256):

| Итераций | Время, с | Итераций/с |
| ---: | ---: | ---: |
| 10 000 | 3.309 | 3 022 |
| 100 000 | 33.119 | 3 019 |
| 1 000 000 | 333.576 | 2 998 |

Запуск: `python3 -m tests.bench_kdf` (по умолчанию 10k, 100k, 1M; 1M занимает несколько минут). Это ожидаемо для учебной реализации на чистом Python; для продакшена используют C-реализации (OpenSSL, `hashlib`).

# Спринт 8 — финальный набор тестов

## 1. Организация

```text
tests/
├── unit/           # модульные тесты отдельных функций
├── integration/    # CLI, OpenSSL, большие файлы
├── vectors/        # KAT-векторы
└── run_tests.py    # единый запускатель
```

```bash
python3 tests/run_tests.py
# или:
python3 -m unittest discover -s tests
```

## 2. Результаты

- **153 теста**, все прошли; 2 пропущены по умолчанию — тесты файлов > 1 ГБ
  (хеширование и AES).
- **Покрытие 94%** (измерено `coverage.py` с параллельным сбором из subprocess:
  `unit`, `integration`, `vectors`).
- Добавлен KAT AES-128 ECB из NIST SP 800-38A:
  `tests/vectors/test_kat.py`.
- Интеграционные тесты CLI: все режимы, хеши, HMAC/CMAC, GCM/AAD, KDF.
- Негативные тесты: неверные ключи/IV/nonce/AAD, подмена шифртекста/тега,
  отсутствующие файлы, права доступа.
- Совместимость: OpenSSL CBC/CFB/OFB/CTR — 8/8; ECB и PBKDF2 — совпадают;
  GCM — NIST SP 800-38D + `pycryptodome` (у `openssl enc` нет AEAD).
- NIST STS: 15/15 тестов, 186/188 подтестов.

## 3. AES benchmark

```bash
python3 -m tests.bench_aes 1048576
```

Прогон на Apple M1, Python 3.14, размер 1 МБ:

| Режим | Шифрование, МБ/с | Расшифрование, МБ/с |
| --- | ---: | ---: |
| ecb | 8.75 | 8.89 |
| cbc | 4.64 | 4.67 |
| cfb | 4.61 | 4.59 |
| ofb | 4.52 | 4.56 |
| ctr | 4.37 | 4.35 |
| gcm | 0.46 | 0.46 |

GCM медленнее из-за GHASH на чистом Python. Для AES-режимов используется
C-примитив `pycryptodome`, но цикл по блокам и XOR выполняются в Python.

## 4. Большие файлы

```bash
CRYPTOCORE_LARGE_TEST=1 python3 -m unittest tests.integration.test_dgst_cli.TestLargeFile
CRYPTOCORE_LARGE_TEST=1 python3 -m unittest tests.integration.test_large_aes
```

Тест AES создаёт файл 1 ГБ + 1 МБ, шифрует и расшифровывает CBC, сравнивает
SHA-256. Требует много памяти и времени, поэтому отключён по умолчанию.

## 5. Документация и QA

Добавлены:

- `API.md` — все публичные модули/функции/классы;
- `USERGUIDE.md` — установка, сценарии, troubleshooting, безопасность;
- `DEVELOPMENT.md` — архитектура, тесты, разработка, релиз;
- `examples/` — рабочие примеры;
- `CHANGELOG.md`, `CONTRIBUTING.md`, `SECURITY.md`;
- `pycryptodome==3.23.0` зафиксирован в `requirements.txt` и `setup.py`.
