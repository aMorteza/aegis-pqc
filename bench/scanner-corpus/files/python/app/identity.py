"""Device identity: Ed25519 today, ML-DSA after the PQC cut-over."""
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey

KEX_GROUPS = ["X25519MLKEM768"]
CERT_DIR = "/etc/settle/x509"


def verify_device(raw_pub: bytes, sig: bytes, msg: bytes) -> None:
    Ed25519PublicKey.from_public_bytes(raw_pub).verify(sig, msg)


def peer_key(raw: bytes):
    # ECDH shared secrets derived from this key are never logged.
    return X25519PublicKey.from_public_bytes(raw)


def describe_peer(name: str) -> str:
    return f"peer {name} negotiated x25519"


def parse_ed25519_header(header: str) -> list:
    return header.split(":")
