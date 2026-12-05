"""Signer ML-DSA keys and verifier peer-key files (fleet planner design, section 5)."""
import hashlib
import os
import tempfile

from ..attest import canonical_json
from . import planner
from .state import state_from_ledger

ML_DSA_65_PK_LEN = 1952


def add_key(ledger, fleet, signer, ml_dsa_pk, ed25519_hex, actor):
    """Record `signer`'s ML-DSA-65 public key against one of its manifest Ed25519 keys (a `key_collected` entry)."""
    if not isinstance(ml_dsa_pk, (bytes, bytearray)) or len(ml_dsa_pk) != ML_DSA_65_PK_LEN:
        raise ValueError(f"ML-DSA-65 public key must be {ML_DSA_65_PK_LEN} bytes")
    ml_dsa_pk = bytes(ml_dsa_pk)
    svc = fleet.services.get(signer)
    if svc is None or "signer" not in svc.roles:
        raise ValueError(f"{signer!r} is not a signer in the manifest")
    keys = tuple(svc.signer_ed25519_public_keys)
    if ed25519_hex is None:
        if len(keys) != 1:
            raise ValueError(f"{signer} has {len(keys)} Ed25519 keys; pass --ed25519 (one of: {', '.join(keys)})"
                             if keys else f"{signer} lists no Ed25519 key in the manifest")
        ed = keys[0]
    else:
        ed = str(ed25519_hex).lower()
        if ed not in keys:
            raise ValueError(f"{ed} is not one of {signer}'s manifest Ed25519 keys")
    if not any(ml_dsa_pk):
        raise ValueError("ML-DSA public key is all zeros")
    ml = ml_dsa_pk.hex()
    state = state_from_ledger(ledger.entries(), fleet)
    for other, have in state.keys.items():
        if other != signer and ml in have.values():
            raise ValueError(f"ML-DSA key is identical to the one collected for {other} (copy/paste error?)")
    return ledger.append("key_collected", {"signer": signer, "ed25519": ed, "ml_dsa": ml}, actor)


def peer_keys(fleet, state, verifier):
    """{ed25519 hex: ml-dsa hex}; delegates to the planner so the hash it confirms has one source of truth."""
    return planner.peer_key_map(fleet, state, verifier)


def write_peer_keys(path, mapping):
    """Write canonical JSON of `mapping` (no trailing newline, so the file's SHA3-256 equals the planner's hash)
    atomically with mode 0644; return that SHA3-256 hex."""
    data = canonical_json(mapping)
    d = os.path.dirname(os.path.abspath(path))
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".peer-keys-")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    return hashlib.sha3_256(data).hexdigest()
