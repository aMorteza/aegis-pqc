"""Fleet keys: collecting ML-DSA keys and writing peer-key files (spec section 5)."""
import hashlib
import os
import stat

import pytest

from aegis.data import aegis_pqc_rollout as rollout
from aegis.fleet import keys
from aegis.fleet.manifest import Service, Trust, graph_sha3
from aegis.fleet.planner import peer_keys_sha3
from aegis.fleet.state import state_from_ledger
from tests._fleet_helpers import ACTOR, make_env

K1, K2, K3 = "a1" * 32, "b2" * 32, "c3" * 32
D = dict(repo="r", path=".", language="Python", external_verifiers="none", self_verifies=False,
         mode_config=None, peer_keys_config=None)


def _svcs():
    return {
        "s": Service(id="s", roles=frozenset({"signer"}), signer_ed25519_public_keys=(K1,),
                     max_signature_lifetime_s=60, **D),
        "m": Service(id="m", roles=frozenset({"signer"}), signer_ed25519_public_keys=(K2, K3),
                     max_signature_lifetime_s=60, **D),
        "v": Service(id="v", roles=frozenset({"verifier"}), signer_ed25519_public_keys=(),
                     max_signature_lifetime_s=0, **D),
    }


@pytest.fixture
def env(tmp_path, monkeypatch):
    fleet, led = make_env(tmp_path, monkeypatch, _svcs(), [Trust("v", "s"), Trust("v", "m")])
    return fleet, led


def pk(n):
    return bytes([n]) * 1952


def _state(fleet, led):
    return state_from_ledger(led.entries(), fleet)


def test_add_key_validates_length_and_signer(env):
    fleet, led = env
    with pytest.raises(ValueError):
        keys.add_key(led, fleet, "s", b"\x01" * 1951, None, ACTOR)
    with pytest.raises(ValueError):
        keys.add_key(led, fleet, "v", pk(1), None, ACTOR)  # not a signer
    with pytest.raises(ValueError):
        keys.add_key(led, fleet, "nope", pk(1), None, ACTOR)
    with pytest.raises(ValueError):
        keys.add_key(led, fleet, "s", pk(1), K2, ACTOR)  # not s's key
    with pytest.raises(ValueError):
        keys.add_key(led, fleet, "s", bytes(1952), None, ACTOR)  # all zeros
    e = keys.add_key(led, fleet, "s", pk(1), None, ACTOR)
    assert e["kind"] == "key_collected"
    assert e["data"] == {"signer": "s", "ed25519": K1, "ml_dsa": pk(1).hex(), "graph_sha3": graph_sha3(fleet)}
    with pytest.raises(ValueError):
        keys.add_key(led, fleet, "m", pk(1), K2, ACTOR)  # copy of s's key
    assert len(led.entries()) == 2


def test_multi_key_signer_needs_ed25519(env):
    fleet, led = env
    with pytest.raises(ValueError):
        keys.add_key(led, fleet, "m", pk(2), None, ACTOR)
    e = keys.add_key(led, fleet, "m", pk(2), K3.upper(), ACTOR)
    assert e["data"]["ed25519"] == K3


def test_peer_keys_map_and_hash_matches_planner(env, tmp_path):
    fleet, led = env
    keys.add_key(led, fleet, "s", pk(1), None, ACTOR)
    keys.add_key(led, fleet, "m", pk(2), K2, ACTOR)
    st = _state(fleet, led)
    m = keys.peer_keys(fleet, st, "v")
    assert m == {K1: pk(1).hex(), K2: pk(2).hex()}
    path = tmp_path / "out" / "peer-keys.json"
    path.parent.mkdir()
    h = keys.write_peer_keys(str(path), m)
    assert h == peer_keys_sha3(fleet, st, "v") == hashlib.sha3_256(path.read_bytes()).hexdigest()
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o644
    assert os.listdir(path.parent) == ["peer-keys.json"]


def test_rotation_changes_hash(env, tmp_path):
    fleet, led = env
    keys.add_key(led, fleet, "s", pk(1), None, ACTOR)
    h1 = keys.write_peer_keys(str(tmp_path / "a.json"), keys.peer_keys(fleet, _state(fleet, led), "v"))
    keys.add_key(led, fleet, "s", pk(3), None, ACTOR)  # rotation: later key replaces earlier
    st = _state(fleet, led)
    assert keys.peer_keys(fleet, st, "v") == {K1: pk(3).hex()}
    assert keys.write_peer_keys(str(tmp_path / "a.json"), keys.peer_keys(fleet, st, "v")) != h1


def test_file_readable_by_helper(env, tmp_path, monkeypatch):
    fleet, led = env
    keys.add_key(led, fleet, "s", pk(1), None, ACTOR)
    path = tmp_path / "peer-keys.json"
    keys.write_peer_keys(str(path), keys.peer_keys(fleet, _state(fleet, led), "v"))
    monkeypatch.setenv("AEGIS_PQC_PEER_KEYS", str(path))
    assert rollout.peer_pqc_key(bytes.fromhex(K1)) == pk(1)
    assert rollout.peer_pqc_key(bytes.fromhex(K2)) is None
