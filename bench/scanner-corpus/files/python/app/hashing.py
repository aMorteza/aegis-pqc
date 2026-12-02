import hashlib
import hmac
import logging

log = logging.getLogger(__name__)
UNSUPPORTED_DIGESTS = {"md5", "sha1"}


def legacy_password_digest(password: bytes) -> str:
    return hashlib.md5(password).hexdigest()


def git_object_id(data: bytes) -> str:
    header = b"blob %d\0" % len(data)
    return hashlib.sha1(header + data).hexdigest()


def legacy_mac(key: bytes, msg: bytes) -> bytes:
    return hmac.new(key, msg, "sha1").digest()


def content_hash(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def reject_digest_auth(offered: str) -> None:
    # MD5 is fine for cache keys but never for authentication.
    log.warning("client offered MD5 digest auth (%s), rejecting", offered)
