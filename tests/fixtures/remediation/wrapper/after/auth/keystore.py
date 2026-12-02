"""Tiny key store: named secrets persisted as hex in a JSON file."""
import json, os


class KeyStore:
    def __init__(self, path):
        self.path = path

    def _load(self):
        if not os.path.exists(self.path):
            return {}
        with open(self.path) as f:
            return json.load(f)

    def get(self, name):
        v = self._load().get(name)
        return bytes.fromhex(v) if v is not None else None

    def put(self, name, value: bytes):
        d = self._load(); d[name] = value.hex()
        with open(self.path, "w") as f:
            json.dump(d, f)
