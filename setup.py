from setuptools import setup, find_packages

setup(
    name="cryptocore",
    version="0.6.0",
    description="Минималистичный CLI-инструмент: шифрование файлов AES-128 (ECB, CBC, CFB, OFB, CTR, GCM; CSPRNG-генерация ключей), хеширование (SHA-256, SHA3-256, BLAKE3), MAC (HMAC, AES-CMAC) и AEAD (GCM, Encrypt-then-MAC)",
    packages=find_packages(include=["src", "src.*"]),
    install_requires=[
        "pycryptodome>=3.20",
    ],
    entry_points={
        "console_scripts": [
            "cryptocore=src.cli_parser:main",
        ],
    },
    python_requires=">=3.9",
)
