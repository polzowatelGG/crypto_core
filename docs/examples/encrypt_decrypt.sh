#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
CRYPTOCORE=${CRYPTOCORE:-python3 -m src.cli_parser}
KEY=2b7e151628aed2a6abf7158809cf4f3c
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
printf 'CryptoCore example\n' | head -c 1000 > "$TMP/plain.bin"

for MODE in cbc cfb ofb ctr; do
    $CRYPTOCORE --algorithm aes --mode "$MODE" --encrypt --key "$KEY" \
        --input "$TMP/plain.bin" --output "$TMP/$MODE.enc" >/dev/null
    $CRYPTOCORE --algorithm aes --mode "$MODE" --decrypt --key "$KEY" \
        --input "$TMP/$MODE.enc" --output "$TMP/$MODE.dec" >/dev/null
    cmp "$TMP/plain.bin" "$TMP/$MODE.dec"
    echo "[OK] $MODE"
done

$CRYPTOCORE --algorithm aes --mode gcm --encrypt --key "$KEY" \
    --input "$TMP/plain.bin" --output "$TMP/gcm.enc" --aad aabbccdd >/dev/null
$CRYPTOCORE --algorithm aes --mode gcm --decrypt --key "$KEY" \
    --input "$TMP/gcm.enc" --output "$TMP/gcm.dec" --aad aabbccdd >/dev/null
cmp "$TMP/plain.bin" "$TMP/gcm.dec"
echo "[OK] gcm + AAD"
