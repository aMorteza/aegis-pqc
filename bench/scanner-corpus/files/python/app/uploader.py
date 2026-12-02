from .keys import sign_blob, new_signing_key
from . import keys as keymod


def publish(artifact: bytes) -> bytes:
    key = new_signing_key()
    return sign_blob(key, artifact)


def device_id():
    return keymod.new_device_identity()
