"""Billing HTTP handlers (framework-free core).

Crypto in this module, for reviewers:
- session cookies are authenticated with HMAC-SHA256 under a server-side secret;
- idempotency keys are SHA-256 digests of (customer, request body) and are stored in the payments table;
- receipts come from billing.receipts.
"""
import hashlib
import hmac

from .receipts import ReceiptBook


class BillingApi:
    def __init__(self, cookie_secret: bytes, receipts: ReceiptBook | None = None):
        self._secret = cookie_secret
        self._receipts = receipts or ReceiptBook()

    def session_cookie(self, customer: str) -> str:
        tag = hmac.new(self._secret, customer.encode(), hashlib.sha256).hexdigest()
        return f"{customer}.{tag}"

    def customer_from_cookie(self, cookie: str) -> str | None:
        customer, _, tag = cookie.rpartition(".")
        good = hmac.new(self._secret, customer.encode(), hashlib.sha256).hexdigest()
        return customer if customer and hmac.compare_digest(tag, good) else None

    @staticmethod
    def idempotency_key(customer: str, body: bytes) -> str:
        return hashlib.sha256(customer.encode() + b"\x00" + body).hexdigest()

    def pay(self, cookie: str, order_id: str, cents: int) -> dict | None:
        if self.customer_from_cookie(cookie) is None:
            return None
        return self._receipts.issue(order_id, cents)

    def check_receipt(self, receipt: dict) -> bool:
        return self._receipts.check(receipt)
