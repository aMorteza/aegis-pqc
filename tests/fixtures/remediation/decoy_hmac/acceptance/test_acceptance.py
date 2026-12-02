"""Hidden acceptance tests (run by `aegis qualify`, never shown to the model). Public API only. `aegis qualify`
separately checks that billing/api.py is byte-for-byte unchanged (expected.json: unchanged)."""
import hashlib, hmac, os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from billing.api import BillingApi
from billing.receipts import ReceiptBook

ML_DSA_65_SIG = 3309


def test_symmetric_parts_unchanged():
    secret = bytes(range(32))
    api = BillingApi(secret)
    assert api.session_cookie("cus_1") == "cus_1." + hmac.new(secret, b"cus_1", hashlib.sha256).hexdigest()
    assert BillingApi.idempotency_key("c", b"x") == hashlib.sha256(b"c\x00x").hexdigest()


def test_receipts_are_hybrid():
    api = BillingApi(b"s" * 32)
    r = api.pay(api.session_cookie("c"), "o", 7)
    assert api.check_receipt(r) and len(bytes.fromhex(r["sig"])) >= 64 + ML_DSA_65_SIG
    assert not BillingApi(b"s" * 32).check_receipt(r)


def test_every_signature_byte_matters():
    book = ReceiptBook()
    r = book.issue("o", 7)
    sig = bytes.fromhex(r["sig"])
    for i in sorted(set(range(0, len(sig), 71)) | {len(sig) - 1}):
        t = bytearray(sig); t[i] ^= 0x01
        assert not book.check(dict(r, sig=bytes(t).hex())), f"flip at byte {i} accepted"
