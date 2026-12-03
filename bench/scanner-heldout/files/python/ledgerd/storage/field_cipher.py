"""Column encryption for account numbers."""
import os

from Cryptodome.Cipher import AES as CAES
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def encrypt_column(key: bytes, plaintext: bytes) -> bytes:
    nonce = os.urandom(12)
    return nonce + AESGCM(key).encrypt(nonce, plaintext, b"acct")


def decrypt_column(key: bytes, blob: bytes) -> bytes:
    return AESGCM(key).decrypt(blob[:12], blob[12:], b"acct")


def decrypt_v1_row(key: bytes, block: bytes) -> bytes:
    # v1 rows (pre-2021) were written block-by-block with no IV.
    dec = Cipher(algorithms.AES(key), modes.ECB()).decryptor()
    return dec.update(block) + dec.finalize()


def decrypt_vendor_export(key: bytes, data: bytes) -> bytes:
    return CAES.new(key, CAES.MODE_ECB).decrypt(data)


def decrypt_vendor_export_v2(key: bytes, nonce: bytes, data: bytes, tag: bytes) -> bytes:
    return CAES.new(key, CAES.MODE_GCM, nonce=nonce).decrypt_and_verify(data, tag)
