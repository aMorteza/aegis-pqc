import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import pytest
from channel.session import Endpoint


def test_both_sides_agree():
    server = Endpoint()
    transcript, key = Endpoint.initiate(server.public_bundle())
    assert len(key) == 32 and server.accept(transcript) == key


def test_fresh_key_per_session_and_per_server():
    server, other = Endpoint(), Endpoint()
    t1, k1 = Endpoint.initiate(server.public_bundle())
    t2, k2 = Endpoint.initiate(server.public_bundle())
    assert k1 != k2 and other.accept(t1) != k1


def test_garbage_transcript_rejected():
    with pytest.raises(ValueError):
        Endpoint().accept(b"short")
