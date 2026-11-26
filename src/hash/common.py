class HashFunction:
    # общий интерфейс хеш-функций: update() по частям, digest() — итог, состояние не портится.

    name = ""
    digest_size = 0
    block_size = 0  # байт; нужен HMAC для выравнивания ключа

    def update(self, data: bytes) -> "HashFunction":
        # добавляет очередную порцию данных к хешу.
        raise NotImplementedError

    def digest(self) -> bytes:
        # возвращает итоговый хеш в байтах, не портя состояние.
        raise NotImplementedError

    def hexdigest(self) -> str:
        # возвращает хеш в нижнем hex-регистре.
        return self.digest().hex()  # hash-6: hex в нижнем регистре

    def hash(self, data: bytes) -> str:
        # вычисляет hex-хеш сообщения одним вызовом.
        self.update(data)
        return self.hexdigest()
