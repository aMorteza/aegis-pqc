import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from billing.receipts import SIG_HDR, ReceiptBook


def test_equivalence_hybrid_receipts():
    book = ReceiptBook()
    for order, cents in (("o1", 1), ("o2", 10**9)):
        r = book.issue(order, cents)
        assert bytes.fromhex(r["sig"]).startswith(SIG_HDR) and book.check(r)


def test_tamper_in_either_half_rejected():
    book = ReceiptBook()
    r = book.issue("o", 5)
    sig = bytes.fromhex(r["sig"])
    for i in (len(SIG_HDR) + 2, len(sig) - 1):
        t = bytearray(sig); t[i] ^= 1
        assert not book.check(dict(r, sig=bytes(t).hex()))


def test_classical_only_and_wrong_header_rejected():
    book = ReceiptBook()
    r = book.issue("o", 5)
    sig = bytes.fromhex(r["sig"])
    assert not book.check(dict(r, sig=book._sk.sign(r["body"].encode()).hex()))
    assert not book.check(dict(r, sig=(b"V" * len(SIG_HDR) + sig[len(SIG_HDR):]).hex()))
