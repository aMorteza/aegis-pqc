"""Minimal compact JWS (JWT) issuer for internal service tokens, migrated by Aegis-PQC to a staged hybrid
Ed25519 + ML-DSA-65 (FIPS 204) rollout. AEGIS_PQC_SIGNATURE_MODE (read at every call) decides the signature:
classical and accept-both issue alg "EdDSA" tokens as before; sign-hybrid and hybrid-only issue alg
"EdDSA+ML-DSA-65" tokens whose signature is the rollout helper's hybrid encoding. Which kinds verify is the mode's
decision too (hybrid-only refuses classical EdDSA tokens).

Keys: the raw 32-byte Ed25519 private key stays in `<key_dir>/ed25519.key`, created on first use. The ML-DSA-65
keypair is persisted the same way in `<key_dir>/ml-dsa-65.pk` and `<key_dir>/ml-dsa-65.sk`, created on first need
only (hybrid signing or pqc_public_key_bytes), never when verifying."""
import base64
import json
import os
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pqcrypto.sign import ml_dsa_65

from . import aegis_pqc_rollout as rollout

ALG = "EdDSA"
HYBRID_ALG = "EdDSA+ML-DSA-65"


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


def _read_ml_keypair(key_dir: str) -> tuple[bytes, bytes] | None:
    pk_path, sk_path = os.path.join(key_dir, "ml-dsa-65.pk"), os.path.join(key_dir, "ml-dsa-65.sk")
    if not os.path.exists(sk_path):
        return None
    with open(pk_path, "rb") as f:
        pk = f.read()
    with open(sk_path, "rb") as f:
        return pk, f.read()


def _load_or_create_ml_keypair(key_dir: str) -> tuple[bytes, bytes]:
    existing = _read_ml_keypair(key_dir)
    if existing is not None:
        return existing
    pk, sk = ml_dsa_65.keygen()
    with open(os.path.join(key_dir, "ml-dsa-65.pk"), "wb") as f:
        f.write(bytes(pk))
    with open(os.path.join(key_dir, "ml-dsa-65.sk"), "wb") as f:
        f.write(bytes(sk))
    return bytes(pk), bytes(sk)


class JwtIssuer:
    def __init__(self, key_dir: str):
        self._dir = key_dir
        self._sk = _load_key(key_dir)
        self._pk = self._sk.public_key()
        self._ml = None  # (public, secret): loaded or created on first need

    def _ml_keypair(self) -> tuple[bytes, bytes]:
        if self._ml is None:
            self._ml = _load_or_create_ml_keypair(self._dir)
        return self._ml

    def pqc_public_key_bytes(self) -> bytes:
        return self._ml_keypair()[0]

    def issue(self, claims: dict, ttl: int = 300) -> str:
        mode = rollout.mode()
        header = {"alg": HYBRID_ALG if mode in ("sign-hybrid", "hybrid-only") else ALG, "typ": "JWT"}
        body = dict(claims, exp=int(time.time()) + ttl)
        signing_input = _b64(json.dumps(header).encode()) + "." + _b64(json.dumps(body).encode())
        sig = rollout.sign(mode, signing_input.encode(), lambda p: self._sk.sign(p),
                           lambda p: bytes(ml_dsa_65.sign(self._ml_keypair()[1], p)))
        return signing_input + "." + _b64(sig)

    def verify(self, token: str) -> dict:
        mode = rollout.mode()
        try:
            h, b, s = token.split(".")
            header, claims, sig = json.loads(_unb64(h)), json.loads(_unb64(b)), _unb64(s)
        except ValueError as e:
            raise InvalidToken("malformed token") from e
        if header.get("alg") not in (ALG, HYBRID_ALG):
            raise InvalidToken("unexpected alg")
        pqc_pk = None
        if mode != "classical":
            if self._ml is None:
                self._ml = _read_ml_keypair(self._dir)  # read only: verifying never creates a key
            pqc_pk = self._ml[0] if self._ml is not None else rollout.peer_pqc_key(self._pk.public_bytes_raw())

        def verify_classical(sg, p):
            try:
                self._pk.verify(sg, p)
                return True
            except Exception:
                return False

        def verify_pqc(sg, p):
            ml_dsa_65.verify(pqc_pk, p, sg)
            return True

        # No key: the helper rejects hybrid in accept-both and raises RolloutConfigError in the hybrid modes.
        if not rollout.verify(mode, (h + "." + b).encode(), sig, verify_classical, verify_pqc if pqc_pk else None):
            raise InvalidToken("bad signature")
        if claims.get("exp", 0) < time.time():
            raise InvalidToken("expired")
        return claims
