from Crypto.Cipher import AES as _AES
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

MAESTRO_ECB_RATES_URL = "https://rates.example.org/ecb/daily"


def seal_legacy(key: bytes, block16: bytes) -> bytes:
    enc = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    return enc.update(block16) + enc.finalize()


def seal_blocks(key: bytes, blocks: bytes) -> bytes:
    mode = modes.ECB()
    enc = Cipher(algorithms.AES(key), mode).encryptor()
    return enc.update(blocks) + enc.finalize()


def seal_legacy_pycryptodome(key: bytes, data: bytes) -> bytes:
    return _AES.new(key, _AES.MODE_ECB).encrypt(data)


def seal(key: bytes, nonce: bytes, data: bytes):
    # Do not use AES in ECB mode here: identical blocks leak structure.
    return _AES.new(key, _AES.MODE_GCM, nonce=nonce).encrypt_and_digest(data)
