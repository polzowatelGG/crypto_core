from setuptools import setup, find_packages

setup(
    name="cryptocore",
    version="1.0.0",
    description="Минималистичный CLI-инструмент: шифрование файлов AES-128 (ECB, CBC, CFB, OFB, CTR, GCM; CSPRNG-генерация ключей), хеширование (SHA-256, SHA3-256, BLAKE3), MAC (HMAC, AES-CMAC), AEAD (GCM, Encrypt-then-MAC) и KDF (PBKDF2-HMAC-SHA256, иерархия ключей)",
    packages=find_packages(include=["src", "src.*"]),
    install_requires=[
        "pycryptodome==3.23.0",
    ],
    entry_points={
        "console_scripts": [
            "cryptocore=src.cli_parser:main",
        ],
    },
    python_requires=">=3.9",
)
