"""Compatibility shim for the batch exporter, which still pins python-jose."""
from jose import jwt as jose_jwt
from jose.constants import ALGORITHMS


def decode_exporter(token: str, public_pem: str) -> dict:
    return jose_jwt.decode(token, public_pem, algorithms=[ALGORITHMS.RS512])


def describe(token: str) -> str:
    # tokens look like header.payload.signature; we never log the signature part
    return token.rsplit(".", 1)[0]
