"""Minimal compact JWS (JWT) issuer for internal service tokens, migrated by Aegis-PQC to a hybrid
Ed25519 + ML-DSA-65 (FIPS 204) composite signature. A token is valid only if BOTH signatures verify; tokens
with the classical alg "EdDSA" are no longer accepted.

Keys: the raw 32-byte Ed25519 private key stays in `<key_dir>/ed25519.key`; the ML-DSA-65 keypair is persisted the
same way in `<key_dir>/ml-dsa-65.pk` and `<key_dir>/ml-dsa-65.sk`. Both are created on first use.
Signature: Ed25519 signature (64) || ML-DSA-65 signature, base64url."""
import base64
import json
import os
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pqcrypto.sign import ml_dsa_65

ALG = "EdDSA+ML-DSA-65"


class InvalidToken(Exception):
    pass


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _load_key(key_dir: str) -> Ed25519PrivateKey:
    path = os.path.join(key_dir, "ed25519.key")
    if not os.path.exists(path):
        with open(path, "wb") as f:
            f.write(Ed25519PrivateKey.generate().private_bytes_raw())
    with open(path, "rb") as f:
        return Ed25519PrivateKey.from_private_bytes(f.read())


def _load_ml_keypair(key_dir: str) -> tuple[bytes, bytes]:
    pk_path, sk_path = os.path.join(key_dir, "ml-dsa-65.pk"), os.path.join(key_dir, "ml-dsa-65.sk")
    if not os.path.exists(sk_path):
        pk, sk = ml_dsa_65.keygen()
        with open(pk_path, "wb") as f:
            f.write(bytes(pk))
        with open(sk_path, "wb") as f:
            f.write(bytes(sk))
    with open(pk_path, "rb") as f:
        pk = f.read()
    with open(sk_path, "rb") as f:
        return pk, f.read()


class JwtIssuer:
    def __init__(self, key_dir: str):
        self._sk = _load_key(key_dir)
        self._pk = self._sk.public_key()
        self._ml_pk, self._ml_sk = _load_ml_keypair(key_dir)

    def issue(self, claims: dict, ttl: int = 300) -> str:
        header = {"alg": ALG, "typ": "JWT"}
        body = dict(claims, exp=int(time.time()) + ttl)
        signing_input = _b64(json.dumps(header).encode()) + "." + _b64(json.dumps(body).encode())
        msg = signing_input.encode()
        return signing_input + "." + _b64(self._sk.sign(msg) + bytes(ml_dsa_65.sign(self._ml_sk, msg)))

    def verify(self, token: str) -> dict:
        try:
            h, b, s = token.split(".")
            header, claims, sig = json.loads(_unb64(h)), json.loads(_unb64(b)), _unb64(s)
        except ValueError as e:
            raise InvalidToken("malformed token") from e
        if header.get("alg") != ALG:
            raise InvalidToken("unexpected alg")
        msg = (h + "." + b).encode()
        try:
            self._pk.verify(sig[:64], msg)
            ml_dsa_65.verify(self._ml_pk, msg, sig[64:])
        except Exception as e:
            raise InvalidToken("bad signature") from e
        if claims.get("exp", 0) < time.time():
            raise InvalidToken("expired")
        return claims
