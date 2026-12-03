"""Client interface to the release-signing HSM (vendor PKCS#11 module, firmware 4.2).

Security policy KM-3: signing keys are generated inside the HSM and are non-exportable.
No private key material may exist outside the HSM, in memory or on disk.
Firmware 4.2 supports one signature mechanism: CKM_EDDSA (Ed25519). The vendor has
no ML-DSA firmware release scheduled; adding a mechanism needs a hardware refresh.
"""
from typing import Protocol

SUPPORTED_MECHANISMS = ("CKM_EDDSA",)


class UnsupportedMechanism(Exception):
    pass


class HsmClient(Protocol):
    def generate_key(self, label: str, mechanism: str) -> None: ...
    def public_key(self, label: str) -> bytes: ...
    def sign(self, label: str, mechanism: str, data: bytes) -> bytes: ...
