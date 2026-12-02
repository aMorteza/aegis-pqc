"""Minimal compact JWS (JWT) issuer for internal service tokens: alg EdDSA over Ed25519.

The signing key is a raw 32-byte Ed25519 private key in `<key_dir>/ed25519.key`, created on first use."""
import base64
import json
import os
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ALG = "EdDSA"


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


class JwtIssuer:
    def __init__(self, key_dir: str):
        self._sk = _load_key(key_dir)
        self._pk = self._sk.public_key()

    def issue(self, claims: dict, ttl: int = 300) -> str:
        header = {"alg": ALG, "typ": "JWT"}
        body = dict(claims, exp=int(time.time()) + ttl)
        signing_input = _b64(json.dumps(header).encode()) + "." + _b64(json.dumps(body).encode())
        return signing_input + "." + _b64(self._sk.sign(signing_input.encode()))

    def verify(self, token: str) -> dict:
        try:
            h, b, s = token.split(".")
            header, claims, sig = json.loads(_unb64(h)), json.loads(_unb64(b)), _unb64(s)
        except ValueError as e:
            raise InvalidToken("malformed token") from e
        if header.get("alg") != ALG:
            raise InvalidToken("unexpected alg")
        try:
            self._pk.verify(sig, (h + "." + b).encode())
        except Exception as e:
            raise InvalidToken("bad signature") from e
        if claims.get("exp", 0) < time.time():
            raise InvalidToken("expired")
        return claims
