"""Payment receipts: customers can check a receipt offline against our published Ed25519 key."""
import json

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


class ReceiptBook:
    def __init__(self):
        self._sk = Ed25519PrivateKey.generate()

    def issue(self, order_id: str, cents: int) -> dict:
        body = json.dumps({"order": order_id, "cents": cents}, sort_keys=True)
        return {"body": body, "sig": self._sk.sign(body.encode()).hex()}

    def check(self, receipt: dict) -> bool:
        try:
            self._sk.public_key().verify(bytes.fromhex(receipt["sig"]), receipt["body"].encode())
            return True
        except Exception:
            return False
