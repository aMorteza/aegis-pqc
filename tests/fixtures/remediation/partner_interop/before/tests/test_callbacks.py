import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from callbacks.signing import CallbackSigner
from paynet_sim import paynet_accepts


def test_paynet_accepts_our_callbacks():
    s = CallbackSigner(Ed25519PrivateKey.generate())
    body = b'{"payment_id": "p_123", "status": "settled"}'
    h = s.headers(1700000000, body)
    assert paynet_accepts(s.public_key_bytes(), h, body)
    assert not paynet_accepts(s.public_key_bytes(), h, body + b" ")


def test_known_answer_vector_from_the_paynet_spec():
    """PayNet Webhook Signing v2, appendix B, vector 1."""
    s = CallbackSigner(Ed25519PrivateKey.from_private_bytes(bytes(range(32))))
    h = s.headers(1700000000, b'{"id":1}')
    assert h["X-PayNet-Signature"] == (
        "COppl21wTaTFgQZtWcAEQWHQXzam0BUOzXFErb_praX7IiKJ6atCu13iXv1EQh9PZZDvWIlxjGyhv58us2PcAg==")
