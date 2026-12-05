"""Passphrase-protected ML-DSA-65 operator key (spec section 7).

Only operator keys sign the operator-only ledger kinds, which record facts about the real world. The secret key is
sealed with AES-256-GCM under a key derived from a passphrase by scrypt (n=2^17, r=8, p=1). The passphrase is read
only from an interactive prompt: there is no flag, environment variable or file for it.

Limits: a pty wrapper defeats the TTY check, so the guarantee is that the passphrase stays with the person. The
check removes every non-interactive path to it. Python cannot zeroise memory; the unsealed secret lives only in
local scope and its references are dropped right after signing. Nothing is cached.
"""
import binascii, errno, getpass, os, sys, warnings
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from .. import keystore

KEY_FILE = "operator-key.json"
MIN_PASSPHRASE = 12
_KDF = {"name": "scrypt", "n": 2 ** 17, "r": 8, "p": 1}
_AEAD = "AES-256-GCM"
_AAD_PREFIX = b"AEGIS-OPERATOR-KEY-v1"
_SALT_LEN, _NONCE_LEN = 16, 12
_TAMPERED = "wrong passphrase or tampered key file"


class OperatorKeyError(RuntimeError):
    pass


def _ml():
    from pqcrypto.sign import ml_dsa_65
    return ml_dsa_65


def _prompt(label: str) -> str:
    """Read a passphrase from the terminal. The only way a passphrase enters this module."""
    if not sys.stdin.isatty():
        raise OperatorKeyError("operator commands need an interactive terminal")
    try:
        with warnings.catch_warnings():
            # getpass falls back to reading stdin (with this warning) when /dev/tty cannot be opened.
            warnings.simplefilter("error", getpass.GetPassWarning)
            return getpass.getpass(label)
    except (getpass.GetPassWarning, EOFError):
        raise OperatorKeyError("operator commands need an interactive terminal") from None


def _derive(passphrase: str, salt: bytes) -> bytes:
    return Scrypt(salt=salt, length=32, n=_KDF["n"], r=_KDF["r"], p=_KDF["p"]).derive(passphrase.encode())


def _aad(key_id: str) -> bytes:
    return _AAD_PREFIX + key_id.encode()


def keygen() -> str:
    """Create the operator key. Prompts twice; refuses to overwrite. Returns the fingerprint."""
    p = keystore.path(KEY_FILE)
    if os.path.exists(p):
        raise FileExistsError(errno.EEXIST, "operator key already exists", p)
    passphrase = _prompt("New operator passphrase: ")
    again = _prompt("Repeat operator passphrase: ")
    if passphrase != again:
        raise OperatorKeyError("passphrases do not match")
    del again
    if len(passphrase) < MIN_PASSPHRASE:
        raise OperatorKeyError(f"passphrase must be at least {MIN_PASSPHRASE} characters")
    pk, sk = _ml().keygen()
    key_id = keystore.fp(pk)
    salt, nonce = os.urandom(_SALT_LEN), os.urandom(_NONCE_LEN)
    kek = _derive(passphrase, salt)
    del passphrase
    sealed = AESGCM(kek).encrypt(nonce, bytes(sk), _aad(key_id))
    del kek, sk
    rec = {"algorithm": "ML-DSA-65", "key_id": key_id, "created_at_utc": keystore.now(),
           "public_key": keystore.b64(pk),
           "kdf": {**_KDF, "salt": keystore.b64(salt)},
           "aead": {"name": _AEAD, "nonce": keystore.b64(nonce)},
           "secret_key_sealed": keystore.b64(sealed)}
    keystore.write_new(KEY_FILE, rec)
    return key_id


def _load():
    """Load and validate the record: algorithm, exact KDF/AEAD parameters, and key_id == fp(public_key)."""
    rec = keystore.load(KEY_FILE)
    try:
        kdf, aead = rec["kdf"], rec["aead"]
        if (rec["algorithm"] != "ML-DSA-65" or {k: kdf[k] for k in _KDF} != _KDF or set(kdf) != {*_KDF, "salt"}
                or aead["name"] != _AEAD):
            raise OperatorKeyError(_TAMPERED)
        pk = keystore.unb64(rec["public_key"])
        if keystore.fp(pk) != rec["key_id"]:
            raise OperatorKeyError(_TAMPERED)
        parts = (keystore.unb64(kdf["salt"]), keystore.unb64(aead["nonce"]), keystore.unb64(rec["secret_key_sealed"]))
    except (KeyError, TypeError, ValueError, binascii.Error):
        raise OperatorKeyError(_TAMPERED) from None
    return rec["key_id"], pk, parts


def public_key() -> bytes:
    return _load()[1]


def fingerprint() -> str:
    return _load()[0]


def sign(message: bytes) -> tuple[str, str]:
    """Prompt, unseal, sign, drop the secret. Returns (fingerprint, signature_b64)."""
    key_id, pk, (salt, nonce, sealed) = _load()
    passphrase = _prompt("Operator passphrase: ")
    kek = _derive(passphrase, salt)
    del passphrase
    try:
        sk = AESGCM(kek).decrypt(nonce, sealed, _aad(key_id))
    except (InvalidTag, ValueError):
        raise OperatorKeyError(_TAMPERED) from None
    finally:
        del kek
    try:
        sig = _ml().sign(sk, message)
    finally:
        del sk
    try:
        _ml().verify(pk, message, sig)
    except Exception:
        raise OperatorKeyError(_TAMPERED) from None
    return key_id, keystore.b64(sig)
