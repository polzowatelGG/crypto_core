#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
CRYPTOCORE=${CRYPTOCORE:-python3 -m src.cli_parser}
KEY=00112233445566778899aabbccddeeff
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
printf 'message for MAC\n' > "$TMP/message.txt"

$CRYPTOCORE dgst --algorithm sha256 --input "$TMP/message.txt"
$CRYPTOCORE dgst --hmac --key "$KEY" --input "$TMP/message.txt" --output "$TMP/message.hmac"
$CRYPTOCORE dgst --hmac --key "$KEY" --input "$TMP/message.txt" --verify "$TMP/message.hmac"
$CRYPTOCORE derive --password "example" --salt 00112233445566778899aabbccddeeff \
    --iterations 1000 --length 32
