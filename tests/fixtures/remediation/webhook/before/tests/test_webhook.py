import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from webhook import WebhookSigner


def test_delivery_verifies():
    s = WebhookSigner()
    assert s.verify(b'{"event":"paid"}', s.headers(b'{"event":"paid"}'))


def test_body_and_timestamp_are_bound():
    s = WebhookSigner()
    h = s.headers(b"a", now=1_000)
    assert not s.verify(b"b", h, now=1_000)
    assert not s.verify(b"a", dict(h, **{"X-Timestamp": "1001"}), now=1_000)


def test_stale_and_malformed_rejected():
    s = WebhookSigner()
    h = s.headers(b"a", now=1_000)
    assert not s.verify(b"a", h, now=2_000)
    assert not s.verify(b"a", {"X-Timestamp": "1000"}, now=1_000)
    assert not s.verify(b"a", dict(h, **{"X-Signature": "!!"}), now=1_000)
