import base64, os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import pytest
from ledger.hybrid import SIG_HDR
from ledger.sign import EntrySigner
from ledger.verify import EntryVerifier


def _resig(e, sig):
    return dict(e, sig=base64.b64encode(sig).decode())


def test_equivalence_across_modules():
    w = EntrySigner()
    r = EntryVerifier(w.public_key())
    for entry in ({}, {"n": 1}, {"memo": "x" * 500}):
        e = w.sign_entry(entry)
        assert base64.b64decode(e["sig"]).startswith(SIG_HDR) and r.verify_entry(e)


def test_tamper_in_either_half_rejected():
    w = EntrySigner()
    r = EntryVerifier(w.public_key())
    e = w.sign_entry({"n": 1})
    sig = base64.b64decode(e["sig"])
    for i in (len(SIG_HDR) + 7, len(sig) - 1):
        t = bytearray(sig); t[i] ^= 1
        assert not r.verify_entry(_resig(e, bytes(t)))


def test_classical_only_rejected():
    w = EntrySigner()
    r = EntryVerifier(w.public_key())
    e = w.sign_entry({"n": 1})
    sig = base64.b64decode(e["sig"])
    assert not r.verify_entry(_resig(e, w._sk.sign(b'{"n":1}')))
    assert not r.verify_entry(_resig(e, b"Y" * len(SIG_HDR) + sig[len(SIG_HDR):]))
    with pytest.raises(ValueError):
        EntryVerifier(w.public_key()[:32])
