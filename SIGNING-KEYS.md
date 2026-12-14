# Signing keys

Run reports that Exocognosis shares from exocognosis.com are signed with the key below. Before you trust a bundle,
check that its signer fingerprint matches this one. The same fingerprint is published at
<https://exocognosis.com/.well-known/aegis-pqc-signing-keys.txt>. Because this copy is on GitHub and that one is on
exocognosis.com, changing only one of them shows up as a mismatch.

| Fingerprint | Algorithm | In use from | Status |
|---|---|---|---|
| `277dc9935439dd4eb1b7c890f4f4de82d2eb0cbe867a1881c7c06910b154627b` | ML-DSA-65 (FIPS 204) | 2026-12-13 | active |

The fingerprint is the SHA3-256 of the raw 1,952-byte public key, in hex. To verify a bundle with it:

```sh
python3 -m venv /tmp/aegis-verify && /tmp/aegis-verify/bin/pip install -q 'pqcrypto==1.0.0'
/tmp/aegis-verify/bin/python -I tools/aegis-verify.py bundle attestation-bundle.json \
  --trust 277dc9935439dd4eb1b7c890f4f4de82d2eb0cbe867a1881c7c06910b154627b
```

For a scan, which has no SHIP verdict, add `--any-verdict`.

Each demo bundle in `docs/demo/` and `examples/` was signed with its own key. That key's fingerprint is in the demo's
README and is not listed here.

If this key is retired or replaced, the change will be recorded here and in the file on exocognosis.com.
