"""Three pluggable transport-authentication modes over the 64-byte frame.

A  classical_ed25519       Ed25519 per packet                (64 B tag)
B  naive_hybrid_mldsa65    Ed25519 || ML-DSA-65 per packet   (3373 B tag)
C  pqc_kem_bootstrap_mac   one-time hybrid X25519+ML-KEM-768 handshake,
                           hybrid-signed once, HKDF-SHA256 -> 256-bit key,
                           per packet HMAC-SHA256/128        (16 B tag)
                           + strict monotonic sequence replay protection.

All primitives are real: `cryptography` (Ed25519, X25519, HKDF, HMAC) and
`pqcrypto==1.0.0` (ML-DSA-65 / FIPS 204, ML-KEM-768 / FIPS 203).
"""
from __future__ import annotations

import hashlib
import hmac

from abc import ABC, abstractmethod
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from pqcrypto.kem import ml_kem_768
from pqcrypto.sign import ml_dsa_65

from .frame import FRAME_SIZE, HEADER, HEADER_SIZE, MAGIC, Frame

ED25519_SIG = 64
MLDSA65_SIG = ml_dsa_65.SIGNATURE_SIZE  # 3309
HYBRID_SIG = ED25519_SIG + MLDSA65_SIG  # 3373
MAC_TAG = 16
_RAW = serialization.Encoding.Raw, serialization.PublicFormat.Raw


class AuthError(Exception):
    """Authentication tag/signature did not verify."""


class ReplayError(AuthError):
    """Sequence number not strictly greater than the last accepted one."""


# --------------------------------------------------------------------------- identities
@dataclass
class HybridIdentity:
    """Ed25519 + ML-DSA-65 signing identity (both must verify)."""

    ed_sk: Ed25519PrivateKey | None
    ed_pk: Ed25519PublicKey
    mldsa_sk: bytes | None
    mldsa_pk: bytes

    @classmethod
    def generate(cls) -> "HybridIdentity":
        ed = Ed25519PrivateKey.generate()
        pk, sk = ml_dsa_65.keygen()
        return cls(ed, ed.public_key(), sk, pk)

    def public_bytes(self) -> bytes:
        return self.ed_pk.public_bytes(*_RAW) + self.mldsa_pk

    @classmethod
    def from_public(cls, raw: bytes) -> "HybridIdentity":
        if len(raw) != 32 + ml_dsa_65.PUBLIC_KEY_SIZE:
            raise ValueError("bad hybrid public key length")
        return cls(None, Ed25519PublicKey.from_public_bytes(raw[:32]), None, raw[32:])

    def sign(self, msg: bytes) -> bytes:
        assert self.ed_sk is not None and self.mldsa_sk is not None, "public-only identity"
        return self.ed_sk.sign(msg) + ml_dsa_65.sign(self.mldsa_sk, msg)

    def verify(self, msg: bytes, sig: bytes) -> None:
        if len(sig) != HYBRID_SIG:
            raise AuthError("bad hybrid signature length")
        try:
            self.ed_pk.verify(sig[:ED25519_SIG], msg)
            ml_dsa_65.verify(self.mldsa_pk, msg, sig[ED25519_SIG:])
        except Exception as exc:  # InvalidSignature / pqcrypto InvalidSignatureError
            raise AuthError(f"hybrid signature invalid: {type(exc).__name__}") from exc


# --------------------------------------------------------------------------- modes
class AuthMode(ABC):
    name: str
    mode_id: int
    tag_size: int

    def datagram_size(self) -> int:
        return HEADER_SIZE + FRAME_SIZE + self.tag_size

    def _hdr(self) -> bytes:
        return HEADER.pack(MAGIC, self.mode_id, 0)

    def seal(self, frame: Frame) -> bytes:
        body = self._hdr() + frame.pack()
        return body + self._tag(body)

    def open(self, datagram: bytes) -> Frame:
        if len(datagram) != self.datagram_size():
            raise AuthError(f"bad length {len(datagram)} != {self.datagram_size()}")
        magic, mode_id, _ = HEADER.unpack_from(datagram)
        if magic != MAGIC or mode_id != self.mode_id:
            raise AuthError("bad header")
        split = HEADER_SIZE + FRAME_SIZE
        body, tag = datagram[:split], datagram[split:]
        self._check(body, tag)
        frame = Frame.unpack(body[HEADER_SIZE:])
        self._post_verify(frame)
        return frame

    def _post_verify(self, frame: Frame) -> None:  # replay hook
        return None

    @abstractmethod
    def _tag(self, body: bytes) -> bytes: ...

    @abstractmethod
    def _check(self, body: bytes, tag: bytes) -> None: ...


class ClassicalEd25519(AuthMode):
    name, mode_id, tag_size = "classical_ed25519", 0xA1, ED25519_SIG

    def __init__(self, sk: Ed25519PrivateKey | None = None, pk: Ed25519PublicKey | None = None):
        self.sk, self.pk = sk, pk

    def _tag(self, body: bytes) -> bytes:
        return self.sk.sign(body)

    def _check(self, body: bytes, tag: bytes) -> None:
        try:
            self.pk.verify(tag, body)
        except InvalidSignature as exc:
            raise AuthError("ed25519 invalid") from exc


class NaiveHybridMLDSA65(AuthMode):
    name, mode_id, tag_size = "naive_hybrid_mldsa65", 0xB2, HYBRID_SIG

    def __init__(self, identity: HybridIdentity):
        self.id = identity

    def _tag(self, body: bytes) -> bytes:
        return self.id.sign(body)

    def _check(self, body: bytes, tag: bytes) -> None:
        self.id.verify(body, tag)


class KemBootstrapMAC(AuthMode):
    name, mode_id, tag_size = "pqc_kem_bootstrap_mac", 0xC3, MAC_TAG

    def __init__(self, session_key: bytes):
        if len(session_key) != 32:
            raise ValueError("session key must be 256-bit")
        self.key = session_key
        self.last_seq: int | None = None
        self.replays_rejected = 0

    def _tag(self, body: bytes) -> bytes:
        return hmac.new(self.key, body, hashlib.sha256).digest()[:MAC_TAG]

    def _check(self, body: bytes, tag: bytes) -> None:
        if not hmac.compare_digest(self._tag(body), tag):
            raise AuthError("hmac invalid")

    def _post_verify(self, frame: Frame) -> None:
        if self.last_seq is not None and frame.seq_no <= self.last_seq:
            self.replays_rejected += 1
            raise ReplayError(f"seq {frame.seq_no} <= last {self.last_seq}")
        self.last_seq = frame.seq_no


MODE_NAMES = (ClassicalEd25519.name, NaiveHybridMLDSA65.name, KemBootstrapMAC.name)


# --------------------------------------------------------------------------- Mode C handshake
# ClientHello  = x25519_pk(32) | mlkem_pk(1184) | hybrid_sig_client(3373)
# ServerHello  = x25519_pk(32) | mlkem_ct(1088) | hybrid_sig_server(3373)
# Client signs  H("CH" | x25519_c | mlkem_pk)
# Server signs  H("SH" | ClientHello | x25519_s | mlkem_ct)
# key = HKDF-SHA256(ikm = x25519_ss | mlkem_ss, salt = 0^32,
#                   info = "pqc-netgate/v1/session" | SHA256(full transcript))
_HS_INFO = b"pqc-netgate/v1/session"
X25519_PK = 32
CH_LEN = X25519_PK + ml_kem_768.PUBLIC_KEY_SIZE + HYBRID_SIG
SH_LEN = X25519_PK + ml_kem_768.CIPHERTEXT_SIZE + HYBRID_SIG


@dataclass
class _ClientState:
    x_sk: X25519PrivateKey
    kem_sk: bytes
    hello: bytes


def _derive(x_ss: bytes, kem_ss: bytes, transcript: bytes) -> bytes:
    info = _HS_INFO + hashlib.sha256(transcript).digest()
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=bytes(32), info=info).derive(x_ss + kem_ss)


def client_hello(client_id: HybridIdentity) -> tuple[bytes, _ClientState]:
    x_sk = X25519PrivateKey.generate()
    kem_pk, kem_sk = ml_kem_768.keygen()
    core = x_sk.public_key().public_bytes(*_RAW) + kem_pk
    hello = core + client_id.sign(b"CH" + core)
    return hello, _ClientState(x_sk, kem_sk, hello)


def server_respond(hello: bytes, client_pub: HybridIdentity, server_id: HybridIdentity) -> tuple[bytes, bytes]:
    if len(hello) != CH_LEN:
        raise AuthError("bad ClientHello length")
    core, sig = hello[: CH_LEN - HYBRID_SIG], hello[CH_LEN - HYBRID_SIG :]
    client_pub.verify(b"CH" + core, sig)
    x_c = X25519PublicKey.from_public_bytes(core[:X25519_PK])
    kem_pk = core[X25519_PK:]
    kem_ct, kem_ss = ml_kem_768.encaps(kem_pk)
    x_sk = X25519PrivateKey.generate()
    s_core = x_sk.public_key().public_bytes(*_RAW) + kem_ct
    response = s_core + server_id.sign(b"SH" + hello + s_core)
    key = _derive(x_sk.exchange(x_c), kem_ss, hello + response)
    return response, key


def client_finish(state: _ClientState, response: bytes, server_pub: HybridIdentity) -> bytes:
    if len(response) != SH_LEN:
        raise AuthError("bad ServerHello length")
    s_core, sig = response[: SH_LEN - HYBRID_SIG], response[SH_LEN - HYBRID_SIG :]
    server_pub.verify(b"SH" + state.hello + s_core, sig)
    x_s = X25519PublicKey.from_public_bytes(s_core[:X25519_PK])
    kem_ss = ml_kem_768.decaps(state.kem_sk, s_core[X25519_PK:])
    return _derive(state.x_sk.exchange(x_s), kem_ss, state.hello + response)


# --------------------------------------------------------------------------- provisioning
def save_identity(ident: HybridIdentity, path_priv, path_pub) -> None:
    """Out-of-band enrollment: write keys to files (private file mode 0600)."""
    import os
    priv = ident.ed_sk.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                     serialization.NoEncryption()) + ident.mldsa_sk + ident.mldsa_pk
    fd = os.open(path_priv, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(priv)
    with open(path_pub, "wb") as f:
        f.write(ident.public_bytes())


def load_identity(path_priv) -> HybridIdentity:
    raw = open(path_priv, "rb").read()
    sk_len = ml_dsa_65.SECRET_KEY_SIZE
    ed = Ed25519PrivateKey.from_private_bytes(raw[:32])
    return HybridIdentity(ed, ed.public_key(), raw[32:32 + sk_len], raw[32 + sk_len:])


def load_public(path_pub) -> HybridIdentity:
    return HybridIdentity.from_public(open(path_pub, "rb").read())
