# Pilot scope: what Aegis will and will not migrate

<!-- Generated from aegis/scope/pilot-v1.json by `python -m aegis.scope`. Do not edit by hand. -->

**Aegis-PQC design-partner pilot scope, version 1 (4-week pilot)**  
Scope `aegis-pilot` version `1`, scope hash (SHA3-256) `95dcc28d82318d1977be1fbcfc56123f94848c8a8b6a759085c73afd3848cf99`.

Aegis migrates only the exact code patterns listed here, only when every finding in a work item carries the listed evidence, and only through the full gate (existing tests, differential tests, 100% kill of patch-derived mutants, signed bundle). Everything else is inventoried and reported, never patched.

## Supported migrations and exact patterns

| Policy (hash) | Language | Pattern | Matches (regex on the finding's code text) | Allowed new dependencies |
|---|---|---|---|---|
| ED25519 -> HYBRID-ED25519-MLDSA65 (`9554face06c178a8`) | Python | `PY-ED25519-001`: pyca/cryptography Ed25519: import of the ed25519 module or use of Ed25519PrivateKey / Ed25519PublicKey | `\bcryptography\.hazmat\.primitives\.asymmetric(?:\.ed25519\b\|\s+import\s+.*\bed25519\b)\|\b(?:ed25519\.)?Ed25519(?:PrivateKey\|PublicKey)\b` | `pqcrypto`, `cryptography` |

## Eligibility evidence

A work item reaches a model only if it passes all of these. Otherwise the item is `HOLD` with the reason, and no model is called.

- **ED25519 -> HYBRID-ED25519-MLDSA65**: every finding has rule `ED25519`, a language in Python and none of `test`, `comment`, `unlexed`, `already_hybrid`, `wire_identifier`; at least one finding is an **anchor**: required evidence `code` (at least one match lies in code, not in a comment, docstring or string literal) and matched code matching one of the patterns above.
- Companion findings (code with no matching pattern, or string literals flagged `string_literal`): **not allowed** in this scope; an item that has any is `HOLD`.
- Scope-wide evidence: `code`. At most 8 files per work item.
- Never targeted (inventoried only): `vendor/*`, `*/vendor/*`, `third_party/*`, `*/third_party/*`, `node_modules/*`, `*/node_modules/*`, `*_pb2.py`, `*_pb2_grpc.py`, `*/generated/*`, `generated/*`, `*/migrations/*`, `migrations/*`, `setup.py`, `conftest.py`, `*/conftest.py`.
- Findings flagged `test` (file is a test file), `comment` (every match lies in a comment or docstring: a mention, not a usage) are listed in the run record as unplanned, with the reason.
- Each finding has a stable ID: SHA3-256 over (rule, path, enclosing symbol, normalised code text, ordinal). It survives line shifts and changes when the symbol or the code changes.
- A patch may not change or remove any other code finding (same stable ID before and after), even in the same directory; such a patch is rejected and retried.
- `--scope-override REASON` lets an out-of-scope item proceed (never a failed precondition). The reason is signed into the bundle, and the verifier rejects overridden bundles unless `--allow-scope-override`.

## Verification steps

1. Run `aegis remediate <repo> --out <dir>` with the partner's model: the run record lists every finding by stable ID, the scope hash, and per item either a HOLD reason or a signed SHIP bundle.
2. For each SHIP item, verify the run record shipped in the PR (`.aegis/attestations/<work_item>.json`) with `python3 tools/aegis-verify.py bundle <record> --trust <signer fingerprint> --require-scope <scope hash printed in this document>`: signature, signer pin, inventory/plan hashes, Merkle root, policy hash and scope hash must all match, the bundle must be format 1.2 under exactly this scope, and the scope must not be overridden.
3. Re-run the repository's own test suite on the PR branch; a human reviews and opens every PR.

## Out of scope for this pilot

- Any language other than Python, including Go and Rust Ed25519 (policies exist, but patch-derived mutants for Go/Rust are not yet generated, so the gate cannot judge them).
- X25519 -> X25519+ML-KEM-768 key agreement (policy exists; no remediation qualification fixture covers it yet).
- RSA, ECDSA, DSA/DH, JWT RS256/ES256, TLS configuration, X.509 certificates, SHA-1/MD5 and AES-ECB: inventoried and ranked only.
- Ed25519 used through any library or wrapper other than pyca/cryptography (PyNaCl, ed25519 package, home-grown wrappers): the item HOLDs on an unrecognised construct.
- Findings whose only match is in a string literal, or files that cannot be parsed: the item HOLDs.
- Test files, vendored, generated and migration code: inventoried, never targeted.
- Protocol or wire-format negotiation, key rotation and data re-encryption across deployed systems.
- Deploying, merging or opening PRs without human review.
