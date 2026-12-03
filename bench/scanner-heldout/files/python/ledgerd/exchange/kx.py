"""Session key agreement with settlement partners."""
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import dh
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from nacl.public import Box, PrivateKey as BoxKey, PublicKey as BoxPub
import oqs

KEM_NAME = "ML-KEM-768"


def _derive(shared: bytes, info: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info).derive(shared)


def x25519_session(peer_raw: bytes) -> tuple[bytes, bytes]:
    ours = X25519PrivateKey.generate()
    shared = ours.exchange(X25519PublicKey.from_public_bytes(peer_raw))
    return _derive(shared, b"ledgerd-x25519"), ours.public_key().public_bytes_raw()


def p384_session(peer_public) -> bytes:
    ours = ec.generate_private_key(ec.SECP384R1())
    return _derive(ours.exchange(ec.ECDH(), peer_public), b"ledgerd-p384")


def ffdh_parameters():
    return dh.generate_parameters(generator=2, key_size=2048)


def box_for_partner(our_sk: bytes, partner_pk: bytes) -> Box:
    return Box(BoxKey(our_sk), BoxPub(partner_pk))


def pq_encapsulate(peer_public: bytes) -> tuple[bytes, bytes]:
    with oqs.KeyEncapsulation(KEM_NAME) as kem:
        ciphertext, secret = kem.encap_secret(peer_public)
    return ciphertext, secret
