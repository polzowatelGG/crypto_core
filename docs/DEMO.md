# Демонстрация CryptoCore

Сценарий на 5–7 минут для показа возможностей инструмента. Все команды
выполняются из корня проекта; если `cryptocore` не установлен, замените его на
`python3 -m src.cli_parser`.

## 1. Подготовка

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
pip install -e .
cryptocore --help
```

## 2. Полный цикл шифрования

```bash
TMP=$(mktemp -d)
printf 'CryptoCore demo: secret data\n' > "$TMP/plain.txt"

# CBC
cryptocore --algorithm aes --mode cbc --encrypt \
    --key 2b7e151628aed2a6abf7158809cf4f3c \
    --input "$TMP/plain.txt" --output "$TMP/plain.cbc"
cryptocore --algorithm aes --mode cbc --decrypt \
    --key 2b7e151628aed2a6abf7158809cf4f3c \
    --input "$TMP/plain.cbc" --output "$TMP/plain.cbc.dec"
diff "$TMP/plain.txt" "$TMP/plain.cbc.dec" && echo "CBC: OK"
```

Повторите для `cfb`, `ofb`, `ctr`, `ecb` или запустите
`bash docs/examples/encrypt_decrypt.sh`.

## 3. GCM и AAD

```bash
KEY=2b7e151628aed2a6abf7158809cf4f3c
AAD=aabbccddeeff

cryptocore --algorithm aes --mode gcm --encrypt \
    --key $KEY --input "$TMP/plain.txt" --output "$TMP/plain.gcm" --aad $AAD
cryptocore --algorithm aes --mode gcm --decrypt \
    --key $KEY --input "$TMP/plain.gcm" --output "$TMP/plain.gcm.dec" --aad $AAD
diff "$TMP/plain.txt" "$TMP/plain.gcm.dec" && echo "GCM: OK"

# Неверный AAD — ожидаемый отказ
cryptocore --algorithm aes --mode gcm --decrypt \
    --key $KEY --input "$TMP/plain.gcm" --output "$TMP/should_fail" --aad deadbeef
echo "exit=$?"   # 1
test ! -e "$TMP/should_fail" && echo "GCM: файл не создан"
```

## 4. Хеш, HMAC, проверка

```bash
cryptocore dgst --algorithm sha256 --input "$TMP/plain.txt"
cryptocore dgst --hmac --key 00112233445566778899aabbccddeeff \
    --input "$TMP/plain.txt" --output "$TMP/plain.hmac"
cryptocore dgst --hmac --key 00112233445566778899aabbccddeeff \
    --input "$TMP/plain.txt" --verify "$TMP/plain.hmac"
```

Измените файл и повторите `--verify` — должен быть код 1.

## 5. KDF

```bash
cryptocore derive --password "demo" --salt 00112233445566778899aabbccddeeff \
    --iterations 1000 --length 32
```

## 6. Тесты

```bash
python3 tests/run_tests.py
bash tests/openssl_compat.sh
```

## 7. Что показать в заключение

- 153 теста, покрытие 94%;
- NIST STS 15/15, 186/188;
- OpenSSL-совместимость 8/8;
- GCM/EtM отвергают подмену AAD/шифртекста/тега;
- PBKDF2 совпадает с `hashlib`/OpenSSL;
- известные ограничения перечислены в `SECURITY.md`.
