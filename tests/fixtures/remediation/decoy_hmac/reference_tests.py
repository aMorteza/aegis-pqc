import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import pytest
from billing.aegis_pqc_rollout import PREFIX, RolloutConfigError
from billing.receipts import ReceiptBook

MODES = ("classical", "accept-both", "sign-hybrid", "hybrid-only")


def _mode(mp, mode):
    mp.setenv("AEGIS_PQC_SIGNATURE_MODE", mode)


def _sig(r):
    return bytes.fromhex(r["sig"])


def _both(mp, book):
    _mode(mp, "classical"); c = book.issue("o", 5)
    _mode(mp, "sign-hybrid"); h = book.issue("o", 5)
    return c, h


@pytest.mark.parametrize("mode", MODES)
def test_round_trip_in_each_mode(monkeypatch, mode):
    _mode(monkeypatch, mode)
    book = ReceiptBook()
    for order, cents in (("o1", 1), ("o2", 10**9)):
        r = book.issue(order, cents)
        assert book.check(r) is True
        assert book.check(dict(r, body=r["body"].replace(str(cents), str(cents + 1)))) is False


def test_signature_kind_per_mode(monkeypatch):
    book = ReceiptBook()
    for mode, hybrid in (("classical", False), ("accept-both", False), ("sign-hybrid", True), ("hybrid-only", True)):
        _mode(monkeypatch, mode)
        sig = _sig(book.issue("o", 5))
        assert sig.startswith(PREFIX) is hybrid and (len(sig) == 64) is (not hybrid)


@pytest.mark.parametrize("mode", ("accept-both", "sign-hybrid"))
def test_accepts_both_kinds(monkeypatch, mode):
    book = ReceiptBook()
    c, h = _both(monkeypatch, book)
    _mode(monkeypatch, mode)
    assert book.check(c) is True and book.check(h) is True


def test_classical_only_and_wrong_header_rejected_in_hybrid_only(monkeypatch):
    book = ReceiptBook()
    c, h = _both(monkeypatch, book)
    _mode(monkeypatch, "hybrid-only")
    assert book.check(c) is False and book.check(h) is True
    sig = _sig(h)
    assert book.check(dict(h, sig=(b"V" * len(PREFIX) + sig[len(PREFIX):]).hex())) is False


def test_classical_mode_rejects_hybrid(monkeypatch):
    book = ReceiptBook()
    c, h = _both(monkeypatch, book)
    _mode(monkeypatch, "classical")
    assert book.check(h) is False and book.check(c) is True


@pytest.mark.parametrize("mode", ("accept-both", "sign-hybrid", "hybrid-only"))
def test_tamper_in_either_half_rejected(monkeypatch, mode):
    book = ReceiptBook()
    _, h = _both(monkeypatch, book)
    _mode(monkeypatch, mode)
    sig = _sig(h)
    for i in (len(PREFIX) + 2, len(sig) - 1):
        t = bytearray(sig); t[i] ^= 1
        assert book.check(dict(h, sig=bytes(t).hex())) is False
    assert book.check(h) is True


def test_classical_tamper_and_garbage_rejected(monkeypatch):
    book = ReceiptBook()
    c, _ = _both(monkeypatch, book)
    t = bytearray(_sig(c)); t[-1] ^= 1
    for mode in ("classical", "accept-both", "sign-hybrid"):
        _mode(monkeypatch, mode)
        assert book.check(dict(c, sig=bytes(t).hex())) is False
        assert book.check(dict(c, sig="zz")) is False and book.check({"body": "x"}) is False


def test_hybrid_from_another_book_rejected(monkeypatch):
    a, b = ReceiptBook(), ReceiptBook()
    a.pqc_public_key_bytes()
    _, h = _both(monkeypatch, b)
    _mode(monkeypatch, "accept-both")
    assert a.check(h) is False


def test_hybrid_mode_without_key_is_loud(monkeypatch):
    for mode in ("sign-hybrid", "hybrid-only"):
        _mode(monkeypatch, mode)
        with pytest.raises(RolloutConfigError):
            ReceiptBook().check({"body": "x", "sig": (b"x" * 64).hex()})


def test_invalid_mode_fails_closed(monkeypatch):
    book = ReceiptBook()
    _mode(monkeypatch, "bogus")
    with pytest.raises(ValueError):
        book.issue("o", 1)
    with pytest.raises(ValueError):
        book.check({"body": "x", "sig": "00"})
