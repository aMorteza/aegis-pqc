# Aegis attestation format

<!-- SPDX-License-Identifier: Apache-2.0 -->
_This specification is licensed under the [Apache License 2.0](../LICENSE-APACHE-2.0)._

This document specifies the evidence format Aegis-PQC produces today, so that
anyone can write an independent verifier. The reference verifier is
[`tools/aegis-verify.py`](../tools/aegis-verify.py): a single file that needs only `pqcrypto`.

Status: **bundle format 1.0**, **anchor format 2**. Pre-1.0: the format may change between minor releases.

## Bundle (format 1.0)

A bundle is a JSON object. Every field except `signature` is the **body**.

| Field | Meaning |
|---|---|
| `bundle_version` | `"1.0"` |
| `tool`, `tool_version` | `"aegis-pqc"` and the engine version |
| `created_at_utc` | ISO 8601 time the bundle was produced (signer clock) |
| `merkle_tree` | `"RFC6962-SHA3-256"` |
| `merkle_root` | Hex root over the evidence leaves (see below) |
| `leaf_count` | Number of leaves |
| `inventory_hash`, `plan_hash` | SHA3-256 (hex) of the canonical inventory and plan |
| `standards_coverage` | Which FIPS standard is used for what |
| `mutation_gate` | Gate result object, or `null` for an inventory-only scan |
| `verdict` | `SHIP` only if the gate passed **and** the bundle is signed; otherwise `HOLD - ...` or `INVENTORY-ONLY - ...` |
| `signature` | Signature object (see below) |

A run record (`aegis-run.json`) wraps the bundle together with the full `inventory` and `plan`, so a verifier can recompute every hash.

### Canonical JSON

`canonical_json(x)` is UTF-8 JSON with keys sorted, separators `,` and `:`, and no ASCII escaping
(Python: `json.dumps(x, sort_keys=True, separators=(",", ":"), ensure_ascii=False)`).
This is close to, but not guaranteed identical to, RFC 8785 JCS for every floating-point value.
Moving to strict JCS is on the [roadmap](ROADMAP.md).

### Evidence leaves and Merkle tree

Leaves, in order: `canonical_json(finding)` for each inventory finding, then `canonical_json(step)` for each plan step.

The tree follows RFC 6962 with H = SHA3-256:

- empty tree: `H("")`
- leaf: `H(0x00 || leaf)`
- node: `H(0x01 || left || right)`, where the left subtree holds the largest power of two strictly less than n leaves

### Signature

```
message = "AEGIS-BUNDLE-v1\n" || hex(SHA3-256(canonical_json(body)))
```

The signature object holds `algorithm`, `status` (`SIGNED` or `UNSIGNED - <reason>`), `backend`
(`local-key-file`, `aws-kms` or `kms-simulated-transport`), `key_id`, `public_key_b64` (the raw 1,952-byte
ML-DSA-65 public key) and `signature_b64` (an ML-DSA-65 signature, FIPS 204).

### Verification

1. `status` must be `SIGNED`.
2. `fingerprint = hex(SHA3-256(raw_public_key))` must be in the verifier's **pinned** set. Never trust the embedded key on its own.
3. Verify the ML-DSA-65 signature over `message`, computed from the received body.
4. If the run record includes them, recompute `inventory_hash`, `plan_hash` and `merkle_root`; all must match.
5. Policy (the reference verifier's default): require `verdict` to start with `SHIP`.

The signer metadata fields (`backend`, `kms_key_id`) sit outside the signed body and are informational only.

## Re-anchor record (format 2)

Countersigns existing evidence under both FIPS 204 and FIPS 205.

```
payload = "AEGIS-REANCHOR-1|" || hex(SHA3-256(evidence)) || "|" || anchored_at_utc || "|" || label
```

The record carries `payload`, `evidence_sha3_256`, `anchored_at_utc`, `label`, and two signature objects:
`ml_dsa_65` and `slh_dsa_sha2_128f`, each with `key_id`, `public_key_b64` and `signature_b64`.

To verify, recompute `payload` from the evidence bytes and the record's time and label, then require:

- it equals the stored `payload`,
- both signatures verify over it,
- both key fingerprints are pinned.

`anchored_at_utc` is the signer's own clock (`timestamp_source` says so). It is not a third-party timestamp.
