# Demo: re-anchor an Ed25519-signed SBOM (TNFL edge closed)

<!-- SPDX-License-Identifier: Apache-2.0 -->

This demo uses a CycloneDX SBOM that a vendor signed years ago with Ed25519. After a CRQC that signature becomes
forgeable. Re-anchoring it now, while it is still unforgeable, moves its trust root to ML-DSA-65 plus SLH-DSA.
The original signature is kept as history.

The format is specified in [ATTESTATION-FORMAT.md, anchor format 3](ATTESTATION-FORMAT.md#artifact-re-anchor-record-anchor-format-3).

## Setup (once)

```bash
python -m aegis keygen anchor          # prints the ML-DSA-65 and SLH-DSA fingerprints to pin
cp examples/reanchor-artifact/sbom.cdx.json .
```

The demo needs an existing signature. In real use you already have `sbom.cdx.json.sig` and the vendor public key, and
you take the vendor fingerprint from your key inventory, never from the file next to the artifact. Here we make one:

```bash
python - <<'PY'
import base64, hashlib
from cryptography.hazmat.primitives import serialization as s
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
k = Ed25519PrivateKey.generate(); art = open("sbom.cdx.json", "rb").read()
open("sbom.cdx.json.sig", "wb").write(base64.b64encode(k.sign(art)))
open("vendor.pub.pem", "wb").write(k.public_key().public_bytes(s.Encoding.PEM, s.PublicFormat.SubjectPublicKeyInfo))
print(hashlib.sha3_256(k.public_key().public_bytes(s.Encoding.Raw, s.PublicFormat.Raw)).hexdigest())
PY
```

## One command in, record out

```bash
python -m aegis reanchor-artifact sbom.cdx.json --sig sbom.cdx.json.sig --classical-key vendor.pub.pem \
  --classical-trust <vendor-fp> --estate-artifact-id art:payments-sbom-4.2.0 --estate-key-id key:release-ed25519
```

```
Re-anchored sbom.cdx.json: Ed25519 signature by pinned key 0530dc0aa8dd898d... verified
  trust root from 2026-12-02T03:46:15.493221+00:00: ML-DSA-65 72a08b3fd29fc115... + SLH-DSA 0f1167a6ad51b431...
  record: sbom.cdx.json.reanchor.json
  TNFL event: sbom.cdx.json.reanchor.tnfl-event.json
```

If the vendor key is not pinned, or the signature does not verify, the command prints `REFUSED: ...`, exits 1 and
writes nothing.

## Verify (standalone, needs only `pqcrypto` and `cryptography`)

```bash
python tools/aegis-verify.py reanchor-artifact sbom.cdx.json.reanchor.json sbom.cdx.json \
  --trust <ml-dsa-fp> --trust <slh-dsa-fp> --classical-trust <vendor-fp> --anchored-not-after 2030-01-01T00:00:00Z
```

On success, every check is `true` and the verifier prints `VERIFIED`. These changes make it print `FAILED`:

- editing one byte of the SBOM;
- swapping the embedded signature;
- leaving the ML-DSA or SLH-DSA key out of `--trust`;
- pinning an attacker's Ed25519 key in place of the vendor's.

## Hand to the topology scorer

`sbom.cdx.json.reanchor.tnfl-event.json` is an `aegis.tnfl.edge_closed` v1 event:

- `edge` is `{key_id: "key:release-ed25519", artifact_id: "art:payments-sbom-4.2.0"}`;
- `record_sha3_256` identifies the record.

The scorer verifies the record, as above, before it marks the edge closed.
