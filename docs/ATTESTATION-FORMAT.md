# Aegis attestation format

<!-- SPDX-License-Identifier: Apache-2.0 -->
_This specification is licensed under the [Apache License 2.0](../LICENSE-APACHE-2.0)._

This document specifies the evidence format Aegis-PQC produces today, so that
anyone can write an independent verifier. The reference verifier is
[`tools/aegis-verify.py`](../tools/aegis-verify.py): a single file that needs only `pqcrypto`. The exact command, the
pinned-key flow and known-good / known-bad bundles are in [`examples/verify/`](../examples/verify/README.md).

Status: **bundle formats 1.0, 1.1 and 1.2 (proposed)**, **anchor format 2**. Pre-1.0: the format may change between minor releases.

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

## Bundle format 1.1 (remediation runs)

Format 1.1 is format 1.0 plus two body fields and one leaf type. It is produced by `aegis remediate`.

| Field | Meaning |
|---|---|
| `subject` | `{repo, work_item, policy, base: {git_commit, tree_sha3}, head: {tree_sha3}, dependencies?}`: what was changed, from which state to which, and against which resolved dependencies |
| `inference_leaf_count` | Number of inference records appended to the leaves |

- **`repo`** is the remote URL with any embedded credentials removed, or the directory name. `git_commit` is null unless the target is itself a git repository root.
- **`tree_sha3`** is SHA3-256 over the sorted `(path, SHA3-256(content))` pairs of the tree, excluding `.aegis/`, `.git/` and caches.
- **`dependencies`** is present only when the repository declared dependencies and they were resolved before the tests ran: `{mode, manifest_sha3, resolved_sha3, package_count}`.
  - `resolved_sha3` is SHA3-256 of `canonical_json(packages)`, where `packages` is the sorted list of `{name, version, hash}` in the run record.
  - `mode` says how much that hash pins:
    - `locked-hashes`: every file was hash-pinned by the lock;
    - `pinned`: top-level `==` pins, with the transitive set resolved at run time;
    - `unpinned-resolved`: ranges resolved at run time.

**Leaves**, in order: findings, plan steps, then one `canonical_json(record)` per model call. Each record is:

```
{op, work_item, provider, model_requested, model_answered, schema_id, prompt_sha3, response_sha3, redactions}
```

**Inference records are informative.** They are integrity-protected by the Merkle root and the signature, but a verifier must not derive a verdict from them.

**The run record** (`.aegis/attestations/<work_item>.json` in the patched tree) carries:
- the item's `inventory`, `plan` and `inference`;
- the `bundle`;
- `dependencies`, when resolved: the full package list, the index (credentials removed), the image digest and the cache key, so `resolved_sha3` can be recomputed.

**A verifier recomputing a 1.1 bundle must:**
- check that `len(inference) == inference_leaf_count`;
- include the inference records in the Merkle leaves.

The `mutation_gate` object of a remediation run lists:
- the mutant fingerprints;
- any `equivalent_mutants`, each with a human justification;
- the new test files.

## Bundle format 1.2 (eligibility; proposed)

Format 1.2 is format 1.1 plus one body field, `eligibility`. `aegis remediate` produces it for every attested work item.
Formats 1.0 and 1.1 are unchanged and still produced (`aegis scan` gives 1.0; a remediation bundle without eligibility
gives 1.1). The leaves are the same as in 1.1, but each finding now carries a stable `id` (see below).

```
eligibility = {
  findings: [{id, rule, pattern, role}],           # sorted by id: exactly the findings this work item migrates
  policy:   {id, language, sha3},                  # sha3 = SHA3-256(canonical_json(policy_definition))
  scope:    {id, version, sha3, override, override_reason}   # sha3 = SHA3-256(canonical_json(scope_document))
}
```

- **Finding ID.** `"F1-" + hex(SHA3-256(canonical_json(["aegis-finding-id/1", rule_id, path, symbol, text, ordinal])))[:32]`.
  - `path`: POSIX, relative to the repository.
  - `symbol`: the innermost enclosing function or class, dotted, or `<module>`.
  - `text`: the code part of the matched line, comments removed and whitespace collapsed.
  - `ordinal`: counts repeats of the same tuple in line order.
  - The ID survives line shifts. It changes when the symbol or the code changes.
- **Finding role.** `"anchor"`: code evidence, and `pattern` names the exact policy pattern it matched. `"companion"`:
  migrated together with an anchor (code no pattern matches, or a string literal flagged with a companion flag), with
  `pattern` null. Every item has at least one anchor. Companions appear only when the scope sets `companions: true`;
  a scope override never admits them.
- **Policy definition.** The policy's id, language, accepted rule ids, required evidence, forbidden context flags,
  companion flags, exact patterns (id, regex), task text, the example's path and hash, and the allowed new dependencies.
- **Scope document.** The pilot allow-list (`aegis/scope/pilot-v2.json` by default). Every key is meaningful, and
  the loader rejects unknown keys, so the scope cannot change without its hash changing. The one optional key,
  `companions` (boolean), is treated as false when absent. `aegis qualify` uses `aegis/scope/qualification-v1.json`.
- **Override.** `override` is true only when the item was outside the scope and the operator passed
  `--scope-override REASON`. The reason is signed. Policy preconditions can never be overridden.

**The run record** additionally carries `policy_definition` and `scope_document`.

**A verifier checking a 1.2 bundle must:**
- do everything required for 1.1;
- check that `eligibility.policy.id == subject.policy`, and that the finding ids are non-empty and unique;
- check that each eligibility finding exists in the run record's inventory with the same `rule`;
- recompute both hashes from `policy_definition` and `scope_document` when the run record includes them;
- by default, fail a bundle whose `scope.override` is true (reference verifier: `--allow-scope-override` accepts it);
- for pilot verification, accept only a 1.2 bundle whose `eligibility.scope.sha3` equals the published pilot scope
  hash (reference verifier: `--require-scope <sha3>`), so a 1.0/1.1 bundle cannot stand in for a scoped run;
- fail any `bundle_version` it does not know.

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

## Artifact re-anchor record (anchor format 3)

Anchor format 3 re-anchors a **customer artifact** that already carries a classical signature. It closes one
TNFL (trust-now-forge-later) edge in the topology trust graph: the edge from a classical signing key to an artifact
signed by that key. It is a separate record version. Bundle formats and anchor format 2 are unchanged. Produced by
`aegis reanchor-artifact`, verified by `aegis-verify.py reanchor-artifact`.

### Reference artifact type: Ed25519-signed CycloneDX SBOM

The v1 implementation supports one artifact type: a CycloneDX JSON SBOM with a **detached Ed25519 signature over the
exact file bytes** (raw 64 bytes or base64), and an Ed25519 public key (PEM SubjectPublicKeyInfo, raw 32 bytes, or base64).

Why this type:

- **Long-lived by mandate.** SBOMs are kept and re-verified for years, for audits, incident response and procurement.
  That is the TNFL case: a forger after a CRQC could rewrite what shipped.
- **Unambiguous message.** A detached signature over exact bytes needs no canonicalization. JSF-embedded and
  in-document signatures would add a canonicalization step to every verifier.
- **Ed25519 over ECDSA.** Ed25519 has one key encoding, deterministic signatures and strict verification in
  `cryptography`, which is already a dependency. The record's `classical.algorithm` field leaves room for ECDSA P-256
  later.

The record never touches the artifact or its signature file. The original signature is copied into the record as
history and stays verifiable.

### Pins (both sides, both schemes)

There are two independent pin sets:

- **PQC pins.** `--trust` / `AEGIS_TRUSTED_KEYS` list the ML-DSA-65 and SLH-DSA fingerprints, as for format 2.
- **Classical pins.** `--classical-trust` / `AEGIS_CLASSICAL_TRUSTED_KEYS` list the Ed25519 fingerprints.
  The fingerprint is `hex(SHA3-256(raw 32-byte public key))`.

A classical fingerprint passed only through `--trust` does **not** count as a classical pin. The signer refuses to
re-anchor without a classical pin. The verifier exits 2 without one.

### Record

```
statement = {
  anchor_version: "3",
  artifact:   {name, media_type, bytes, sha3_256, sha256},
  classical:  {algorithm: "Ed25519", signed_message: "exact artifact bytes",
               public_key_b64, key_fingerprint_sha3_256, signature_b64, signature_sha3_256},
  trust_root: {ml_dsa_65_key_id, slh_dsa_sha2_128f_key_id, from_utc, statement},
  estate:     {artifact_id | null, key_id | null},    # caller-supplied topology ids (--estate-artifact-id/--estate-key-id)
  anchored_at_utc, timestamp_source
}
payload = "AEGIS-REANCHOR-ARTIFACT-3\n" || hex(SHA3-256(canonical_json(statement)))
record  = {anchor_version: "3", statement, payload,
           ml_dsa_65:         {standard, key_id, public_key_b64, signature_b64},
           slh_dsa_sha2_128f: {standard, key_id, public_key_b64, signature_b64}}
```

The domain prefix `AEGIS-REANCHOR-ARTIFACT-3` differs from format 2's `AEGIS-REANCHOR-1`, so a signature for one format
never verifies as the other.

`trust_root.statement` is fixed text. A verifier rebuilds it from the other fields and requires an exact match:

> From `<from_utc>`, the ML-DSA-65 key `<ml id>` and the SLH-DSA-SHA2-128f key `<slh id>` are the trust root for
> this artifact. The Ed25519 signature by key `<classical fp>` verified under a pinned key at that time and is kept as
> history; after this time it must not be accepted on its own.

`trust_root.from_utc` must equal `anchored_at_utc`.

### Verification

Every check is recomputed. A missing field is a failure, never a skipped check.

1. `anchor_version` is `"3"` in the record and in the statement.
2. `payload` equals the value recomputed from `statement`.
3. `sha3_256`, `sha256` and `bytes` match the artifact the verifier holds.
4. For each of ML-DSA-65 and SLH-DSA-SHA2-128f:
   - the key fingerprint is in the PQC pin set;
   - it equals the matching `trust_root.*_key_id`;
   - the signature verifies over `payload`.
5. Classical:
   - the algorithm is Ed25519 and the message is the exact artifact bytes;
   - `fp(public_key)` equals `key_fingerprint_sha3_256` and is in the **classical** pin set;
   - `signature_sha3_256` matches the signature;
   - the Ed25519 signature **still verifies** over the artifact. The verifier checks this itself and never relies on
     the signer having checked it.
6. `trust_root.statement` and `from_utc` match as described above.
7. Optional policy, `--anchored-not-after <ISO-8601>`: `anchored_at_utc` must not be later than the cutoff.

### Threat analysis

**Unpinned key: blocked.** An attacker signs the SBOM with their own Ed25519 key and asks for a re-anchor.

- `aegis reanchor-artifact` refuses because the key is not pinned.
- Suppose a rogue signer holding the real PQC keys skips that check. The verifier still fails on
  `classical_key_pinned`.
- If the classical check is skipped entirely and the record carries a garbage signature, the verifier fails on
  `classical_signature_still_valid`.

Tests cover all three cases.

**Forgery under a pinned key: not detectable, a residual risk.** Suppose the pinned classical key was stolen, or a CRQC
already exists when the re-anchor happens. A forged Ed25519 signature then verifies exactly like a real one, and the
re-anchor would launder it into a PQC trust root. No verifier can tell the two apart. The mitigations are procedural:

- **Re-anchor early.** Re-anchor before any credible CRQC date and before key retirement. Remove compromised keys from
  the classical pin set.
- **Set a cutoff.** Verifiers should pass `--anchored-not-after` set to the estate's declared cutoff (per key or per
  estate). A record anchored after that date is rejected.
- **Use third-party time.** `anchored_at_utc` is the signer's own clock, so the cutoff is only as honest as the signer.
  Pair each record with an RFC 3161 timestamp or a transparency-log entry. Neither is implemented yet.

**Signer trust.** The PQC anchor keys assert that a classical check happened. That assertion is only as good as the
anchor key custody. For production keys, use KMS (`AEGIS_SIGNER=kms`), as for bundles.

### TNFL edge-closed event (`aegis.tnfl.edge_closed`, version 1)

Next to the record, `aegis reanchor-artifact` writes `<record>.tnfl-event.json` for the topology scorer:

| Field | Meaning |
|---|---|
| `event_type`, `event_version` | `"aegis.tnfl.edge_closed"`, `"1"` |
| `edge.key_id` | Trust-graph key vertex: `estate.key_id` if supplied, else the classical key fingerprint |
| `edge.artifact_id` | Artifact vertex: `estate.artifact_id` if supplied, else the artifact SHA3-256 |
| `classical_key_fingerprint_sha3_256`, `artifact_sha3_256` | Cryptographic ids, always present, so a consumer can cross-check the estate ids |
| `state` | `"closed"` |
| `closed_at_utc` | `trust_root.from_utc` (self-asserted, like `anchored_at_utc`) |
| `new_signer` | `{ml_dsa_65_key_id, slh_dsa_sha2_128f_key_id}` |
| `record_sha3_256` | SHA3-256 of `canonical_json(record)` |
| `requires` | Reminder that the record must be verified first |

**The event is unsigned and is only a hint.** A consumer must check the following before it marks an edge closed:

- the record verifies under `aegis-verify.py reanchor-artifact` with the consumer's own PQC pins, classical pins and
  cutoff;
- `SHA3-256(canonical_json(record))` equals `record_sha3_256`;
- `edge` matches the record's `estate` ids, or its fingerprints when no ids were supplied.

**Proposed scorer semantics (topology milestones M2/M3, not implemented here).** The model's TNFL trust graph has
key vertices with trust parameters, artifacts with a `signer`, `C` and `A`, and issuer→subject edges. After a closed
event, the artifact's effective signer for verifiers that enforce format 3 is the PQC pair in `new_signer`. Its
classical forgery window is closed from `closed_at_utc`. Verifiers that still accept the bare Ed25519 signature keep the
original edge open. The scorer should therefore apply the event per verifier population, using the key's
`verifier_updatable` parameter. It should not apply the event globally.

## Relying-party policy (verifier flags)

A valid signature proves who attested what; a policy decides whether that is enough for you. The reference
verifier evaluates these over **signed** fields only, after the signature and pin checks, and reports each as a
`policy_*` check. All are optional; a bundle without a mutation gate fails any mutation policy.

| Flag | Check | Signed field |
|---|---|---|
| `--min-mutation-score F` | `killed / (total_mutants - len(equivalent_mutants)) >= F` (0..1) | `mutation_gate` |
| `--min-mutants N` | judged mutants (`total_mutants - len(equivalent_mutants)`) `>= N` | `mutation_gate` |
| `--max-equivalent N` | human-marked equivalent mutants `<= N` | `mutation_gate.equivalent_mutants` |
| `--base-commit SHA` | `subject.base.git_commit` starts with SHA (at least 7 hex characters) | `subject` (1.1+) |

Flag values are validated before any record is read; a malformed value is a usage error (exit 2):
`--min-mutation-score` outside 0..1, a negative `--min-mutants` or `--max-equivalent`, a `--base-commit` that is not
7-64 hex characters, a `--require-scope` that is not 64 hex characters, or an `--anchored-not-after` without a
timezone. A malformed record (not JSON, or a field of the wrong type, such as a non-object `eligibility` or
`subject`) fails verification (exit 1) and never raises.
