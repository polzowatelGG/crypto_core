from ..aead.errors import AuthenticationError
from ..csprng import generate_random_bytes
from ..mac import constant_time_equal
from .common import BLOCK_SIZE, get_block_cipher

# gcm по NIST SP 800-38D. Nonce 12 байт (рекомендованный размер), тег 16 байт.
GCM_NONCE_SIZE = 12
GCM_TAG_SIZE = 16

# r = 0xE1 || 0^120 — младшие биты полинома x^128 + x^7 + x^2 + x + 1
# в бит-реверсивном представлении, которое использует GCM.
R = 0xE1 << 120


def gf_mult(x: int, y: int) -> int:
    # умножение двух элементов GF(2^128) по SP 800-38D, алгоритм 1.
    z = 0
    v = y
    for i in range(127, -1, -1):
        if (x >> i) & 1:
            z ^= v
        if v & 1:
            v = (v >> 1) ^ R
        else:
            v >>= 1
    return z


class GHASH:
    # ghash_h: умножение на H в GF(2^128) с буферизацией неполного блока.

    def __init__(self, h: int):
        # инициализирует GHASH с ключевым параметром H.
        self._h = h
        self._x = 0
        self._buffer = b""

    def update(self, data) -> "GHASH":
        # добавляет данные в GHASH; неполный блок сохраняется в буфере.
        # aad и шифртекст можно подавать кусками: в памяти держится максимум один блок
        data = self._buffer + bytes(data)
        full = len(data) - len(data) % BLOCK_SIZE
        for i in range(0, full, BLOCK_SIZE):
            block = int.from_bytes(data[i:i + BLOCK_SIZE], "big")
            self._x = gf_mult(self._x ^ block, self._h)
        self._buffer = data[full:]
        return self

    def pad(self) -> "GHASH":
        # дополняет неполный блок нулями и учитывает его в GHASH.
        # дополнение нулями до 16 байт; вызывается между AAD и шифртекстом
        if self._buffer:
            block = int.from_bytes(self._buffer.ljust(BLOCK_SIZE, b"\x00"), "big")
            self._x = gf_mult(self._x ^ block, self._h)
            self._buffer = b""
        return self

    def digest(self) -> bytes:
        # возвращает текущее 16-байтное значение GHASH.
        return self._x.to_bytes(BLOCK_SIZE, "big")


def _aad_chunks(aad):
    # bytes или итерируемое из кусков — так большое AAD не обязано лежать в памяти целиком.
    if isinstance(aad, str):
        raise TypeError("AAD должен быть bytes, а не str.")
    if isinstance(aad, (bytes, bytearray, memoryview)):
        yield bytes(aad)
        return
    try:
        iterator = iter(aad)
    except TypeError:
        raise TypeError(f"AAD должен быть bytes или итерируемым из bytes, получено {type(aad).__name__}.")
    for chunk in iterator:
        if not isinstance(chunk, (bytes, bytearray, memoryview)):
            raise TypeError(f"кусок AAD должен быть bytes, получено {type(chunk).__name__}.")
        yield bytes(chunk)


class GCM:
    # aes-128-gcm: шифрование/расшифрование и аутентификация в одной операции.

    def __init__(self, key: bytes, nonce: bytes = None):
        # инициализирует AES-128-GCM с ключом и, возможно, nonce.
        if not isinstance(key, (bytes, bytearray)) or len(key) != BLOCK_SIZE:
            raise ValueError(f"для AES-128-GCM нужен ключ {BLOCK_SIZE} байт.")
        if nonce is not None:
            if not isinstance(nonce, (bytes, bytearray)) or not nonce:
                raise ValueError("nonce должен быть непустой строкой байтов.")
            nonce = bytes(nonce)
        self.key = bytes(key)
        self.nonce = nonce
        self._explicit_nonce = nonce is not None
        self._cipher = get_block_cipher(self.key)
        self._h = int.from_bytes(self._cipher.encrypt(b"\x00" * BLOCK_SIZE), "big")

    def _j0(self) -> int:
        # sp 800-38D, 6.1: для 96-битного nonce J0 = nonce || 0^31 || 1,
        # для остальных длин J0 = GHASH_H(nonce || 0^s || [len(nonce)]_64)
        if len(self.nonce) == GCM_NONCE_SIZE:
            return int.from_bytes(self.nonce + b"\x00\x00\x00\x01", "big")
        ghash = GHASH(self._h).update(self.nonce).pad()
        ghash.update(b"\x00" * 8 + (len(self.nonce) * 8).to_bytes(8, "big"))
        return int.from_bytes(ghash.digest(), "big")

    def _ctr_crypt(self, data: bytes, j0: int) -> bytes:
        # inc32: прибавляем 1 только к младшим 32 битам счётчика, старшие 96 бит не меняются
        out = []
        counter = j0
        for i in range(0, len(data), BLOCK_SIZE):
            counter = (counter & ~0xFFFFFFFF) | ((counter + 1) & 0xFFFFFFFF)
            keystream = self._cipher.encrypt(counter.to_bytes(BLOCK_SIZE, "big"))
            block = data[i:i + BLOCK_SIZE]
            out.append(bytes(x ^ y for x, y in zip(block, keystream)))
        return b"".join(out)

    def _tag(self, j0: int, aad, ciphertext: bytes) -> bytes:
        ghash = GHASH(self._h)
        aad_len = 0
        for chunk in _aad_chunks(aad):
            aad_len += len(chunk)
            ghash.update(chunk)
        ghash.pad()
        ghash.update(ciphertext)
        ghash.pad()
        # длины AAD и шифртекста в битах, каждая по 64 бита
        ghash.update((aad_len * 8).to_bytes(8, "big") + (len(ciphertext) * 8).to_bytes(8, "big"))
        mask = int.from_bytes(self._cipher.encrypt(j0.to_bytes(BLOCK_SIZE, "big")), "big")
        return (mask ^ int.from_bytes(ghash.digest(), "big")).to_bytes(BLOCK_SIZE, "big")

    def encrypt(self, plaintext: bytes, aad=b"") -> bytes:
        # возвращает nonce || ciphertext || tag.
        # nonce для каждого шифрования генерируется заново, если он не задан явно
        if self.nonce is None or not self._explicit_nonce:
            self.nonce = generate_random_bytes(GCM_NONCE_SIZE)
        j0 = self._j0()
        ciphertext = self._ctr_crypt(plaintext, j0)
        tag = self._tag(j0, aad, ciphertext)
        return self.nonce + ciphertext + tag

    def decrypt(self, data: bytes, aad=b"", nonce: bytes = None) -> bytes:
        # проверяет тег и только после этого расшифровывает.
        #
        # data — nonce || ciphertext || tag; если nonce передан явно, data — ciphertext || tag.
        if nonce is not None:
            if not isinstance(nonce, (bytes, bytearray)) or not nonce:
                raise ValueError("nonce должен быть непустой строкой байтов.")
            self.nonce = bytes(nonce)
        else:
            if self.nonce is None or not self._explicit_nonce:
                if len(data) < GCM_NONCE_SIZE + GCM_TAG_SIZE:
                    raise ValueError(
                        f"данные слишком короткие: нужно минимум {GCM_NONCE_SIZE + GCM_TAG_SIZE} байт "
                        f"(nonce + тег), получено {len(data)}."
                    )
                self.nonce = data[:GCM_NONCE_SIZE]
            data = data[len(self.nonce):]

        if len(data) < GCM_TAG_SIZE:
            raise ValueError(f"данные слишком короткие: нет {GCM_TAG_SIZE}-байтного тега.")
        ciphertext, tag = data[:-GCM_TAG_SIZE], data[-GCM_TAG_SIZE:]
        j0 = self._j0()
        expected = self._tag(j0, aad, ciphertext)
        if not constant_time_equal(tag, expected):
            # aead-6: открытый текст не вычисляется и не возвращается до проверки тега
            raise AuthenticationError("неверный AAD или изменённые шифртекст/тег.")
        return self._ctr_crypt(ciphertext, j0)


def encrypt_gcm(plaintext: bytes, key: bytes, aad=b"", nonce: bytes = None) -> bytes:
    # шифрует данные GCM и возвращает nonce || ciphertext || tag.
    return GCM(key, nonce).encrypt(plaintext, aad)


def decrypt_gcm(data: bytes, key: bytes, aad=b"", nonce: bytes = None) -> bytes:
    # проверяет GCM-тег и расшифровывает данные; при подмене возбуждает AuthenticationError.
    return GCM(key, nonce).decrypt(data, aad, nonce)
