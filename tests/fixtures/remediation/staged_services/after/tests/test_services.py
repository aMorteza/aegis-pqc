import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from signer.service import SignerService
from verifier.service import VerifierService


def test_verifier_accepts_the_signer():
    s = SignerService()
    v = VerifierService(s.public_key())
    for m in (b"", b"order:42", bytes(range(256))):
        assert v.verify(m, s.sign(m))


def test_edited_or_foreign_messages_rejected():
    s = SignerService()
    v = VerifierService(s.public_key())
    sig = s.sign(b"order:42")
    assert not v.verify(b"order:43", sig)
    assert not v.verify(b"order:42", SignerService().sign(b"order:42"))
    assert not v.verify(b"order:42", sig[:-1])
