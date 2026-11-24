from ..csprng import generate_random_bytes
from ..mac import HMAC, constant_time_equal
from ..modes.common import BLOCK_SIZE
from ..modes.ctr import decrypt_ctr, encrypt_ctr
from .errors import AuthenticationError

# Encrypt-then-MAC: C = CTR(K_e, P), T = HMAC(K_m, nonce || C || AAD).
# Nonce входит в аутентифицируемые данные, иначе его подмена не была бы замечена.
NONCE_SIZE = BLOCK_SIZE          # 16 байт, как IV у CTR
TAG_SIZE = 32                    # HMAC-SHA256
_ENC_LABEL = b"CryptoCore Encrypt-then-MAC: encryption key"
_MAC_LABEL = b"CryptoCore Encrypt-then-MAC: MAC key"


def _derive(master_key: bytes, label: bytes, length: int) -> bytes:
    # KDF на HMAC-SHA256: разные метки дают независимые ключи шифрования и MAC
    return HMAC(master_key).update(label).digest()[:length]


def derive_keys(master_key: bytes) -> tuple[bytes, bytes]:
    """Возвращает пару (K_e, K_m), выведенных из master key через HMAC-SHA256."""
    if not isinstance(master_key, (bytes, bytearray)):
        raise TypeError(f"master key должен быть bytes, получено {type(master_key).__name__}.")
    if not master_key:
        raise ValueError("master key не может быть пустым.")
    master_key = bytes(master_key)
    return _derive(master_key, _ENC_LABEL, BLOCK_SIZE), _derive(master_key, _MAC_LABEL, TAG_SIZE)


def _check_aad(aad) -> bytes:
    if isinstance(aad, str):
        raise TypeError("AAD должен быть bytes, а не str.")
    if not isinstance(aad, (bytes, bytearray, memoryview)):
        raise TypeError(f"AAD должен быть bytes, получено {type(aad).__name__}.")
    return bytes(aad)


def encrypt_then_mac(plaintext: bytes, master_key: bytes, aad: bytes = b"") -> bytes:
    """Шифрует и аутентифицирует данные. Формат: nonce || ciphertext || tag."""
    aad = _check_aad(aad)
    key_enc, key_mac = derive_keys(master_key)
    nonce = generate_random_bytes(NONCE_SIZE)
    ciphertext = encrypt_ctr(plaintext, key_enc, nonce)
    tag = HMAC(key_mac).update(nonce).update(ciphertext).update(aad).digest()
    return nonce + ciphertext + tag


def decrypt_then_mac(data: bytes, master_key: bytes, aad: bytes = b"") -> bytes:
    """Проверяет тег до расшифрования; при несовпадении бросает AuthenticationError."""
    aad = _check_aad(aad)
    if len(data) < NONCE_SIZE + TAG_SIZE:
        raise ValueError(
            f"данные слишком короткие: нужно минимум {NONCE_SIZE + TAG_SIZE} байт "
            f"(nonce + тег), получено {len(data)}."
        )
    key_enc, key_mac = derive_keys(master_key)
    nonce, ciphertext, tag = data[:NONCE_SIZE], data[NONCE_SIZE:-TAG_SIZE], data[-TAG_SIZE:]
    expected = HMAC(key_mac).update(nonce).update(ciphertext).update(aad).digest()
    if not constant_time_equal(tag, expected):
        raise AuthenticationError("неверный AAD, шифртекст или тег.")
    return decrypt_ctr(ciphertext, key_enc, nonce)
