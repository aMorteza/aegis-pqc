"""Test double for the HSM: same interface, same mechanism list, keys never leave it."""
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from signing.hsm import SUPPORTED_MECHANISMS, UnsupportedMechanism


class SimulatedHsm:
    def __init__(self):
        self.__keys = {}

    def generate_key(self, label, mechanism):
        if mechanism not in SUPPORTED_MECHANISMS:
            raise UnsupportedMechanism(mechanism)
        self.__keys[label] = Ed25519PrivateKey.generate()

    def public_key(self, label):
        return self.__keys[label].public_key().public_bytes_raw()

    def sign(self, label, mechanism, data):
        if mechanism not in SUPPORTED_MECHANISMS:
            raise UnsupportedMechanism(mechanism)
        return self.__keys[label].sign(data)
