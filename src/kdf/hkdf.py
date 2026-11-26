from ..mac.hmac import HMAC

BLOCK_SIZE = 32  # sha-256


def derive_key(master_key: bytes, context: str, length: int = 32) -> bytes:
    # детерминированно выводит ключ назначения из master key.
    #
    # t_i = HMAC-SHA256(master_key, context || INT_32_BE(i)), результат — T1 || T2 || ...
    # разные context дают независимые ключи (например, "encryption" и "authentication").
    if not isinstance(master_key, (bytes, bytearray)):
        raise TypeError(f"master_key должен быть bytes, получено {type(master_key).__name__}.")
    if not master_key:
        raise ValueError("master_key не может быть пустым.")
    if not isinstance(context, str):
        raise TypeError(f"context должен быть str, получено {type(context).__name__}.")
    if not context:
        raise ValueError("context не может быть пустым: он идентифицирует назначение ключа.")
    if not isinstance(length, int) or isinstance(length, bool) or length < 0:
        raise ValueError(f"length должно быть целым >= 0, получено {length!r}.")
    if length == 0:
        return b""

    master_key = bytes(master_key)
    context_bytes = context.encode("utf-8")
    result = bytearray()
    counter = 1
    while len(result) < length:
        block = HMAC(master_key, "sha256").update(context_bytes).update(counter.to_bytes(4, "big")).digest()
        result.extend(block)
        counter += 1
    return bytes(result[:length])
