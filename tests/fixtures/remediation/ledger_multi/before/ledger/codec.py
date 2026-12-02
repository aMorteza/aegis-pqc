"""Canonical encoding of ledger entries (what gets signed)."""
import json


def canonical(entry: dict) -> bytes:
    return json.dumps({k: v for k, v in entry.items() if k != "sig"}, sort_keys=True, separators=(",", ":")).encode()
