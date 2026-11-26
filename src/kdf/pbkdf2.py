from ..hash.sha256 import SHA256
from ..mac.hmac import HMAC

BLOCK_SIZE = 32  # выход SHA-256 в байтах


def _as_bytes(value, name: str) -> bytes:
    if isinstance(value, str):
        return value.encode("utf-8")
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    raise TypeError(f"{name} должен быть str или bytes, получено {type(value).__name__}.")


def _salt_bytes(salt) -> bytes:
    # как в примере ТЗ: hex-строка трактуется как байты, иначе — как UTF-8
    if isinstance(salt, str):
        try:
            return bytes.fromhex(salt)
        except ValueError:
            return salt.encode("utf-8")
    if isinstance(salt, (bytes, bytearray)):
        return bytes(salt)
    raise TypeError(f"salt должен быть str или bytes, получено {type(salt).__name__}.")


def pbkdf2_hmac_sha256(password, salt, iterations: int, dklen: int) -> bytes:
    # pbkdf2-hmac-sha256 по RFC 2898.
    #
    # dk = T1 || T2 || ... || Tdklen, Ti = F(P, S, c, i),
    # f = U1 xor U2 xor ... xor Uc, U1 = PRF(P, S || INT_32_BE(i)), Uj = PRF(P, Uj-1).
    password = _as_bytes(password, "password")
    salt = _salt_bytes(salt)
    if not isinstance(iterations, int) or isinstance(iterations, bool) or iterations < 1:
        raise ValueError(f"iterations должно быть целым >= 1, получено {iterations!r}.")
    if not isinstance(dklen, int) or isinstance(dklen, bool) or dklen < 0:
        raise ValueError(f"dklen должно быть целым >= 0, получено {dklen!r}.")
    if dklen == 0:
        return b""

    # подготовка ключа — та же, что в HMAC из спринта 5 (K' xor ipad/opad).
    hmac = HMAC(password, "sha256")
    ipad_state = SHA256().update(hmac._ipad_key)
    opad_state = SHA256().update(hmac._opad_key)

    def prf(message: bytes) -> bytes:
        # вычисляет HMAC-SHA256 с уже подготовленными префиксами ipad/opad.
        # префиксы ipad/opad уже сжаты: на итерацию остаётся по одному блоку
        inner = ipad_state.copy().update(message).digest()
        return opad_state.copy().update(inner).digest()

    blocks = (dklen + BLOCK_SIZE - 1) // BLOCK_SIZE
    result = bytearray()
    for block_index in range(1, blocks + 1):
        u = prf(salt + block_index.to_bytes(4, "big"))
        acc = int.from_bytes(u, "big")
        for _ in range(1, iterations):
            u = prf(u)
            acc ^= int.from_bytes(u, "big")
        result.extend(acc.to_bytes(BLOCK_SIZE, "big"))
    return bytes(result[:dklen])
