# пример использования библиотеки CryptoCore.
from src.aead import decrypt_then_mac, encrypt_then_mac
from src.csprng import generate_random_bytes
from src.hash import SHA256
from src.kdf import derive_key
from src.mac import HMAC
from src.modes.gcm import decrypt_gcm, encrypt_gcm

key = generate_random_bytes(16)
nonce = generate_random_bytes(12)
plaintext = b"hello CryptoCore"
aad = b"header"

blob = encrypt_gcm(plaintext, key, aad, nonce)
assert decrypt_gcm(blob, key, aad) == plaintext

master = generate_random_bytes(32)
enc_key = derive_key(master, "encryption", 16)
mac_key = derive_key(master, "authentication", 32)
assert enc_key != mac_key
assert HMAC(mac_key).compute(plaintext) == HMAC(mac_key).compute(plaintext)
assert SHA256().update(plaintext).hexdigest() == SHA256().update(plaintext).hexdigest()

etm = encrypt_then_mac(plaintext, master, aad)
assert decrypt_then_mac(etm, master, aad) == plaintext
print("python_api.py: OK")
