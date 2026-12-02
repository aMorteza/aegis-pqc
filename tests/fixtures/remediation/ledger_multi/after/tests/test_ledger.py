import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from ledger.sign import EntrySigner
from ledger.verify import EntryVerifier


def test_reader_verifies_writer():
    w = EntrySigner()
    r = EntryVerifier(w.public_key())
    chain = [w.sign_entry({"n": i, "amount": 10 * i}) for i in range(3)]
    assert r.verify_chain(chain)


def test_edited_or_foreign_entries_rejected():
    w = EntrySigner()
    r = EntryVerifier(w.public_key())
    e = w.sign_entry({"n": 1, "amount": 10})
    assert not r.verify_entry(dict(e, amount=11))
    assert not r.verify_entry({"n": 1, "amount": 10})
    assert not r.verify_entry(EntrySigner().sign_entry({"n": 1, "amount": 10}))
