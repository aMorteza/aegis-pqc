import hashlib
import hmac
from hashlib import sha1 as _sha1

DEDUP_DIGEST = "md5"
CONTENT_DIGEST = "sha256"


def dedup_key(row: bytes) -> str:
    """Cheap dedup key, not a security boundary."""
    return hashlib.new(DEDUP_DIGEST, row).hexdigest()


def etag(blob: bytes) -> str:
    return hashlib.md5(blob, usedforsecurity=False).hexdigest()


def content_address(blob: bytes) -> str:
    return hashlib.new(CONTENT_DIGEST, blob).hexdigest()


def legacy_object_id(blob: bytes) -> str:
    return _sha1(blob).hexdigest()


def sign_callback(secret: bytes, body: bytes) -> str:
    return hmac.new(secret, body, hashlib.sha1).hexdigest()


def sign_callback_v2(secret: bytes, body: bytes) -> str:
    return hmac.new(secret, body, hashlib.sha256).hexdigest()


def file_checksum(path: str) -> str:
    h = hashlib.blake2b(digest_size=32)
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()
