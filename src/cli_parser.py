import argparse
import os
import sys
from typing import Iterator, Optional
from .aead.errors import AuthenticationError
from .csprng import CSPRNGError, generate_random_bytes
from .file_io import is_same_file, iter_input_chunks, read_input_file, write_output_file, write_stdout
from .hash import ALGORITHMS
from .kdf import pbkdf2_hmac_sha256
from .mac import CMAC, HMAC, constant_time_equal
from .modes.common import BLOCK_SIZE
from .modes.ecb import encrypt_ecb, decrypt_ecb
from .modes.cbc import encrypt_cbc, decrypt_cbc
from .modes.cfb import encrypt_cfb, decrypt_cfb
from .modes.ofb import encrypt_ofb, decrypt_ofb
from .modes.ctr import encrypt_ctr, decrypt_ctr
from .modes.gcm import GCM_NONCE_SIZE, GCM_TAG_SIZE, decrypt_gcm, encrypt_gcm

# режимы, которым нужен IV: (функция шифрования, функция расшифрования)
IV_MODES = {
    "cbc": (encrypt_cbc, decrypt_cbc),
    "cfb": (encrypt_cfb, decrypt_cfb),
    "ofb": (encrypt_ofb, decrypt_ofb),
    "ctr": (encrypt_ctr, decrypt_ctr),
}

# аргументы, которые есть только у шифрования (CLI-3 спринта 4: dgst их не принимает);
# --key с dgst допустим только вместе с --hmac/--cmac
ENC_ONLY_OPTIONS = ("--mode", "--encrypt", "--decrypt", "--iv", "--aad")

def nonempty_path(value: str) -> str:
    # проверяет, что путь не пустой.
    # пустой путь иначе молча считался бы «аргумент не указан»
    if not value:
        raise argparse.ArgumentTypeError("путь не может быть пустым.")
    return value

def build_parser() -> argparse.ArgumentParser:
    # создаёт argparse-парсер шифрования/расшифрования.
    parser = argparse.ArgumentParser(
        prog="cryptocore",
        description="Минималистический криптографический провайдер (CryptoCore). "
                    "Шифрование/расшифрование файлов; для хеширования: cryptocore dgst --help; "
                    "для получения ключей: cryptocore derive --help.",
        allow_abbrev=False,  # иначе argparse молча принимает сокращения вроде --enc или --k
    )

    parser.add_argument(
        "--algorithm", # выбор алгоритма шифрования
        required=True,
        choices=["aes"],
        help="Шифр для использования.", # пока что только AES
    )
    parser.add_argument(
        "--mode", # выбор режима работы блочного шифра
        required=True,
        choices=["ecb", "gcm", *IV_MODES],
        help="Режим работы блочного шифра (ecb, cbc, cfb, ofb, ctr, gcm).",
    )

    operation_group = parser.add_mutually_exclusive_group(required=True)
    operation_group.add_argument(
        "--encrypt", action="store_true", help="Зашифровать входной файл." # выбор операции шифрования
    )
    operation_group.add_argument(
        "--decrypt", action="store_true", help="Расшифровать входной файл." # и расшифрования
    )

    parser.add_argument(
        "--key",
        required=False,
        help="Ключ в виде hex-строки (32 hex-символа = 16 байт для AES-128). "
             "Обязателен для --decrypt; при --encrypt без --key ключ генерируется и выводится в stdout.",
    )
    parser.add_argument(
        "--iv",
        required=False,
        help="IV/nonce в виде hex-строки: 32 hex-символа для CBC/CFB/OFB/CTR, "
             "24 hex-символа (12 байт) для GCM. Только для --decrypt; если не указан, "
             "IV читается из начала входного файла.",
    )
    parser.add_argument(
        "--aad",
        required=False,
        help="Associated data в виде hex-строки. Только для режима gcm; по умолчанию пусто.",
    )
    parser.add_argument(
        "--input", required=True, dest="input_path", type=nonempty_path, help="Путь к входному файлу." # уточнение формата входного файла
    )
    parser.add_argument(
        "--output", required=False, dest="output_path", type=nonempty_path, help="Путь к выходному файлу." # уточнение формата выходного файла
    )

    return parser

def build_dgst_parser() -> argparse.ArgumentParser:
    # создаёт argparse-парсер команды dgst.
    parser = argparse.ArgumentParser(
        prog="cryptocore dgst",
        description="Вычисление message digest (хеша) файла или кода аутентификации (HMAC, AES-CMAC).",
        allow_abbrev=False,
    )
    parser.add_argument(
        "--algorithm", required=False, choices=list(ALGORITHMS),
        help="Хеш-функция. Обязательна для обычного хеша; с --hmac по умолчанию sha256.",
    )
    mac_group = parser.add_mutually_exclusive_group()
    mac_group.add_argument(
        "--hmac", action="store_true", help="Вычислить HMAC (RFC 2104) с ключом --key.",
    )
    mac_group.add_argument(
        "--cmac", action="store_true", help="Вычислить AES-128-CMAC (NIST SP 800-38B) с ключом --key.",
    )
    parser.add_argument(
        "--key", required=False,
        help="Ключ MAC в виде hex-строки; обязателен с --hmac/--cmac. "
             "Для HMAC — любой длины, для CMAC — 16 байт.",
    )
    parser.add_argument(
        "--verify", required=False, dest="verify_path", metavar="FILE", type=nonempty_path,
        help="Сравнить вычисленный MAC со значением из файла (формат вывода 'MAC  FILE'). "
             "Код возврата 0 при совпадении, 1 — иначе.",
    )
    parser.add_argument(
        "--input", required=True, dest="input_path", type=nonempty_path,
        help="Путь к входному файлу ('-' — стандартный ввод).",
    )
    parser.add_argument(
        "--output", required=False, dest="output_path", type=nonempty_path,
        help="Записать хеш или MAC в файл вместо stdout (в том же формате).",
    )
    return parser

def build_derive_parser() -> argparse.ArgumentParser:
    # создаёт argparse-парсер команды derive.
    parser = argparse.ArgumentParser(
        prog="cryptocore derive",
        description="Получение ключа из пароля (PBKDF2-HMAC-SHA256, RFC 2898).",
        allow_abbrev=False,
    )
    parser.add_argument(
        "--password", required=True,
        help="Пароль как строка (при необходимости экранируйте её в shell).",
    )
    parser.add_argument(
        "--salt", required=False,
        help="Salt в виде hex-строки. Если не указан, генерируется случайный 16-байтный salt.",
    )
    parser.add_argument(
        "--iterations", type=int, default=100_000,
        help="Число итераций PBKDF2 (по умолчанию 100000).",
    )
    parser.add_argument(
        "--length", type=int, default=32,
        help="Длина ключа в байтах (по умолчанию 32).",
    )
    parser.add_argument(
        "--algorithm", choices=["pbkdf2"], default="pbkdf2",
        help="Алгоритм KDF (сейчас только pbkdf2).",
    )
    parser.add_argument(
        "--output", required=False, dest="output_path", metavar="FILE", type=nonempty_path,
        help="Записать ключ в файл сырыми байтами (salt в файл не пишется).",
    )
    return parser

def parse_salt(salt: str) -> bytes:
    # переводит hex-строку salt в байты.
    # cli-2 / IO-2: salt передаётся hex-строкой
    try:
        return bytes.fromhex(salt)
    except ValueError:
        raise ValueError("Salt должен быть в формате hex-строки (чётное число символов 0-9, a-f).")

def run_derive(argv: list[str]) -> None:
    # выполняет команду derive: PBKDF2 и запись ключа.
    parser = build_derive_parser()
    reject_duplicate_options(parser, argv)
    args = parser.parse_args(argv)

    if args.iterations < 1:
        parser.error("--iterations должно быть >= 1.")
    if args.length < 1:
        parser.error("--length должно быть >= 1.")

    try:
        salt_bytes = parse_salt(args.salt) if args.salt is not None else generate_random_bytes(16)
    except ValueError as e:
        print(f"Ошибка: {e}", file=sys.stderr)
        sys.exit(1)
    except CSPRNGError as e:
        print(f"Ошибка генерации случайных данных: {e}", file=sys.stderr)
        sys.exit(1)

    if args.iterations < 100_000:
        print("[WARNING] Меньше 100000 итераций: для паролей это считается слабой защитой.",
              file=sys.stderr)

    try:
        key = pbkdf2_hmac_sha256(args.password, salt_bytes, args.iterations, args.length)
    except (TypeError, ValueError) as e:
        print(f"Ошибка KDF: {e}", file=sys.stderr)
        sys.exit(1)

    if args.output_path is not None:  # io-3: сырые байты, без hex и без salt
        write_output_file(args.output_path, key)

    # cli-3: KEY_HEX  SALT_HEX
    write_stdout(f"{key.hex()}  {salt_bytes.hex()}\n".encode())

def option_names(argv: list[str]) -> Iterator[str]:
    # извлекает имена длинных опций из argv.
    # имена длинных опций из командной строки, в том числе в форме --opt=value
    for token in argv:
        if token.startswith("--"):
            yield token.split("=", 1)[0]

def reject_duplicate_options(parser: argparse.ArgumentParser, argv: list[str]) -> None:
    # запрещает повторяющиеся длинные опции.
    # argparse молча берёт последнее значение повторённой опции — считаем это ошибкой
    seen = set()
    for name in option_names(argv):
        if name in seen:
            parser.error(f"аргумент {name} указан несколько раз.")
        seen.add(name)

def format_digest_line(digest_hex: str, path: str) -> str:
    # форматирует строку HASH  PATH как *sum-утилиты.
    # cli-4: формат *sum-утилит 'HASH  PATH'; как в coreutils, обратный слэш и перевод строки
    # в имени экранируются, а сама строка тогда начинается с обратного слэша
    if "\\" in path or "\n" in path:
        return "\\" + digest_hex + "  " + path.replace("\\", "\\\\").replace("\n", "\\n")
    return f"{digest_hex}  {path}"

def parse_mac_key(key: str) -> bytes:
    # переводит hex-ключ MAC в байты произвольной длины.
    # cli-2: hex-строка произвольной (но ненулевой) длины
    try:
        key_bytes = bytes.fromhex(key)
    except ValueError:
        raise ValueError("ключ должен быть в формате hex-строки (чётное число символов 0-9, a-f).")
    if not key_bytes:
        raise ValueError("ключ не может быть пустым.")
    return key_bytes

def read_expected_mac(path: str) -> bytes:
    # читает ожидаемый MAC из файла формата MAC  FILE.
    # io-2: файл в формате вывода 'MAC  FILE'; берём первое слово, пробелы и имя файла игнорируем
    text = read_input_file(path).decode("utf-8", errors="replace")
    words = text.split()
    if not words:
        raise ValueError(f"файл '{path}' пуст: в нём нет значения MAC.")
    value = words[0].removeprefix("\\")  # строка с экранированным именем начинается с '\'
    try:
        return bytes.fromhex(value)
    except ValueError:
        raise ValueError(f"в файле '{path}' нет корректного hex-значения MAC.")

def validate_key(key: str) -> bytes: # придумать проверку по длине и валидности
    # проверяет hex-ключ AES-128 и возвращает 16 байт.
    try:
        key_bytes = bytes.fromhex(key)
    except ValueError:
        raise ValueError("Ключ должен быть в формате hex-строки.")
    if len(key_bytes) != 16:
        raise ValueError(f"Для AES-128 нужно 16 байт, получено {len(key_bytes)}.")
    return key_bytes

def weak_key_reason(key: bytes) -> Optional[str]:
    # возвращает причину, если ключ выглядит слабым.
    # cli-5: простые эвристики для очевидно слабых ключей
    if len(set(key)) == 1:
        return f"все байты ключа одинаковые (0x{key[0]:02x})"
    steps = {(key[i + 1] - key[i]) % 256 for i in range(len(key) - 1)}
    if steps == {1}:
        return "байты ключа идут по возрастанию подряд"
    if steps == {255}:
        return "байты ключа идут по убыванию подряд"
    if len(set(key)) <= 2:
        return "ключ состоит всего из двух различных байт"
    return None

def validate_iv(iv: str) -> bytes:
    # проверяет hex-IV длиной 16 байт.
    try:
        iv_bytes = bytes.fromhex(iv)
    except ValueError:
        raise ValueError("IV должен быть в формате hex-строки.")
    if len(iv_bytes) != BLOCK_SIZE:
        raise ValueError(f"IV должен быть длиной {BLOCK_SIZE} байт, получено {len(iv_bytes)}.")
    return iv_bytes

def validate_nonce(nonce: str) -> bytes:
    # проверяет hex-nonce GCM длиной 12 байт.
    # cli-3/CLI-4 спринта 6: у GCM nonce 12 байт, а не 16-байтный IV
    try:
        nonce_bytes = bytes.fromhex(nonce)
    except ValueError:
        raise ValueError("Nonce должен быть в формате hex-строки.")
    if len(nonce_bytes) != GCM_NONCE_SIZE:
        raise ValueError(f"Nonce для GCM должен быть длиной {GCM_NONCE_SIZE} байт, "
                         f"получено {len(nonce_bytes)}.")
    return nonce_bytes

def parse_aad(aad: str) -> bytes:
    # переводит hex-строку AAD в байты.
    # cli-2 спринта 6: AAD — hex-строка, пустая допустима
    try:
        return bytes.fromhex(aad)
    except ValueError:
        raise ValueError("AAD должен быть в формате hex-строки (чётное число символов 0-9, a-f).")

def run_dgst(argv: list[str]) -> None:
    # выполняет dgst: хеш, HMAC/CMAC и проверку MAC.
    parser = build_dgst_parser()
    reject_duplicate_options(parser, argv)
    for name in option_names(argv):  # cli-3: аргументы шифрования не принимаются
        if name in ENC_ONLY_OPTIONS:
            parser.error(f"аргумент {name} относится к шифрованию и не применим к команде dgst.")
    args = parser.parse_args(argv)
    mac_mode = args.hmac or args.cmac
    if not mac_mode:
        for name, value in (("--key", args.key), ("--verify", args.verify_path)):
            if value is not None:
                parser.error(f"аргумент {name} допустим только вместе с --hmac или --cmac.")
        if args.algorithm is None:
            parser.error("требуется аргумент --algorithm.")
    elif args.key is None:  # cli-2
        parser.error("--key обязателен при --hmac и --cmac.")
    if args.cmac and args.algorithm is not None:
        parser.error("--algorithm не применим к --cmac: CMAC строится на AES-128, а не на хеш-функции.")
    if args.verify_path is not None and args.output_path is not None:
        parser.error("--verify и --output нельзя использовать вместе.")
    if args.output_path is not None and is_same_file(args.input_path, args.output_path):
        parser.error("--output совпадает с --input: входной файл был бы перезаписан хешем.")

    try:
        if args.hmac:
            hasher = HMAC(parse_mac_key(args.key), args.algorithm or "sha256")
        elif args.cmac:
            hasher = CMAC(parse_mac_key(args.key))
        else:
            hasher = ALGORITHMS[args.algorithm]()
        # читаем заранее, чтобы не хешировать большой файл зря при испорченном файле с ожидаемым MAC
        expected = read_expected_mac(args.verify_path) if args.verify_path is not None else None
    except ValueError as e:
        print(f"Ошибка: {e}", file=sys.stderr)
        sys.exit(1)

    for chunk in iter_input_chunks(args.input_path):  # io-2: по частям, память не растёт
        hasher.update(chunk)

    if expected is not None:  # cli-4: проверка MAC
        label = "HMAC" if args.hmac else "CMAC"
        if constant_time_equal(hasher.digest(), expected):
            write_stdout(f"[OK] {label} verification successful\n".encode())
            return
        print(f"[ERROR] {label} verification failed", file=sys.stderr)
        sys.exit(1)

    # io-3: одни и те же байты и для stdout, и для файла; имя кодируется как в файловой системе
    line = os.fsencode(format_digest_line(hasher.hexdigest(), args.input_path) + "\n")

    if args.output_path is not None:  # cli-5: в файл вместо stdout
        write_output_file(args.output_path, line)
    else:
        write_stdout(line)

def run_enc(argv: list[str]) -> None:
    # выполняет шифрование или расшифрование файла.
    parser = build_parser()
    reject_duplicate_options(parser, argv)
    args = parser.parse_args(argv)

    # cli-3: при шифровании IV/nonce генерируется, передавать его нельзя
    if args.encrypt and args.iv is not None:
        parser.error("--iv допускается только при --decrypt (при шифровании IV/nonce генерируется автоматически).")
    if args.mode == "ecb" and args.iv is not None:
        parser.error("режим ECB не использует IV, --iv с ним недопустим.")
    # cli-2 спринта 6: AAD имеет смысл только в аутентифицированном режиме
    if args.aad is not None and args.mode != "gcm":
        parser.error("--aad применим только к режиму gcm.")

    # cli-4: без ключа расшифровать нельзя
    if args.decrypt and args.key is None:
        parser.error("--key обязателен при --decrypt.")

    try:
        key_bytes = validate_key(args.key) if args.key is not None else None
        if args.iv is None:
            iv_bytes = None
        elif args.mode == "gcm":
            iv_bytes = validate_nonce(args.iv)
        else:
            iv_bytes = validate_iv(args.iv)
        aad_bytes = parse_aad(args.aad) if args.aad is not None else b""
    except ValueError as e:
        print(f"Ошибка: {e}", file=sys.stderr)
        sys.exit(1)

    if key_bytes is not None:
        reason = weak_key_reason(key_bytes)
        if reason:
            print(f"[WARNING] Ключ выглядит слабым: {reason}. "
                  f"Для шифрования лучше не указывать --key — тогда ключ будет сгенерирован случайно.",
                  file=sys.stderr)

    if args.output_path is not None and is_same_file(args.input_path, args.output_path):
        parser.error("--output совпадает с --input: исходный файл был бы перезаписан.")

    output_path = args.output_path if args.output_path is not None else (
        args.input_path + (".enc" if args.encrypt else ".dec")
    )

    data = read_input_file(args.input_path)

    try:
        if key_bytes is None:                                        # cli-3: генерация ключа
            key_bytes = generate_random_bytes(16)                    # key-1: 16 байт для AES-128
            print(f"[INFO] Generated random key: {key_bytes.hex()}", flush=True)  # key-2: один раз, в stdout

        if args.mode == "gcm":
            if args.encrypt:
                iv_bytes = generate_random_bytes(GCM_NONCE_SIZE)     # cli-3: случайный nonce 12 байт
                # aead-5 / IO-1: <nonce><ciphertext><tag>
                result = encrypt_gcm(data, key_bytes, aad_bytes, iv_bytes)
            else:
                if iv_bytes is None:                                 # cli-4: nonce из начала файла
                    if len(data) < GCM_NONCE_SIZE + GCM_TAG_SIZE:
                        raise ValueError(
                            f"входной файл слишком короткий ({len(data)} байт): "
                            f"нужны минимум {GCM_NONCE_SIZE} байт nonce и {GCM_TAG_SIZE} байт тега."
                        )
                    iv_bytes, data = data[:GCM_NONCE_SIZE], data[GCM_NONCE_SIZE:]
                result = decrypt_gcm(data, key_bytes, aad_bytes, iv_bytes)
        elif args.mode == "ecb":
            result = encrypt_ecb(data, key_bytes) if args.encrypt else decrypt_ecb(data, key_bytes)
        elif args.encrypt:
            encrypt_fn, _ = IV_MODES[args.mode]
            iv_bytes = generate_random_bytes(BLOCK_SIZE)             # iv-1: CSPRNG
            result = iv_bytes + encrypt_fn(data, key_bytes, iv_bytes)  # iv-2: <IV><Ciphertext>
        else:
            _, decrypt_fn = IV_MODES[args.mode]
            if iv_bytes is None:                                     # iv-3: IV из начала файла
                if len(data) < BLOCK_SIZE:
                    raise ValueError(
                        f"входной файл слишком короткий ({len(data)} байт): "
                        f"нет полного {BLOCK_SIZE}-байтного IV в начале файла."
                    )
                iv_bytes, data = data[:BLOCK_SIZE], data[BLOCK_SIZE:]
            result = decrypt_fn(data, key_bytes, iv_bytes)
    except AuthenticationError as e:
        # cli-5 / IO-3: при провале аутентификации выходной файл не создаётся и не пишется
        print(f"[ERROR] Аутентификация не пройдена: {e}", file=sys.stderr)
        sys.exit(1)
    except ValueError as e:
        print(f"Ошибка при обработке данных: {e}", file=sys.stderr)
        sys.exit(1)
    except CSPRNGError as e:
        print(f"Ошибка генерации случайных данных: {e}", file=sys.stderr)
        sys.exit(1)

    write_output_file(output_path, result)

    if args.encrypt:
        print(f"Шифрование файла '{args.input_path}' в '{output_path}' с использованием алгоритма {args.algorithm} в режиме {args.mode}.")
        if args.mode == "gcm":
            print(f"Nonce (записан в начало выходного файла): {iv_bytes.hex()}")
        elif args.mode != "ecb":
            print(f"IV (записан в начало выходного файла): {iv_bytes.hex()}")
    else:
        print(f"Расшифрование файла '{args.input_path}' в '{output_path}' с использованием алгоритма {args.algorithm} в режиме {args.mode}.")

def main(argv: Optional[list[str]] = None) -> None:
    # точка входа CLI: выбирает encrypt, dgst или derive.
    argv = sys.argv[1:] if argv is None else argv
    if argv and argv[0] == "dgst":  # cli-1: подкоманда хеширования
        run_dgst(argv[1:])
    elif argv and argv[0] == "derive":  # cli-1 спринта 7: подкоманда KDF
        run_derive(argv[1:])
    else:  # шифрование — без подкоманды, как в ТЗ спринтов 1–3
        run_enc(argv)

if __name__ == "__main__":
    main()
