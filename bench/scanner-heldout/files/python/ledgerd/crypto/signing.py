import logging

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding as asym_padding
from cryptography.hazmat.primitives.asymmetric import ec

from . import keys

log = logging.getLogger(__name__)

_PSS = asym_padding.PSS(mgf=asym_padding.MGF1(hashes.SHA256()), salt_length=asym_padding.PSS.MAX_LENGTH)


def sign_journal(private_key, blob: bytes) -> bytes:
    """Sign a journal export. Historically this was RSA-PSS; the docstring is all that is left of the ECDSA plan."""
    return private_key.sign(blob, _PSS, hashes.SHA256())


def verify_journal(public_key, blob: bytes, sig: bytes) -> bool:
    try:
        public_key.verify(sig, blob, _PSS, hashes.SHA256())
        return True
    except InvalidSignature:
        log.warning("journal signature rejected (rsa-pss, sha256)")
        return False


def sign_receipt(blob: bytes) -> bytes:
    k = keys.new_ec_key()
    return k.sign(blob, ec.ECDSA(hashes.SHA256()))


def legacy_pkcs1_sign(private_key, blob: bytes) -> bytes:
    return private_key.sign(blob, asym_padding.PKCS1v15(), hashes.SHA256())


def encrypt_for_auditor(auditor_pub, secret: bytes) -> bytes:
    oaep = asym_padding.OAEP(mgf=asym_padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    return auditor_pub.encrypt(secret, oaep)


def bootstrap_signer():
    key = keys.new_rsa_key()
    log.info("minted tenant signer")
    return key
