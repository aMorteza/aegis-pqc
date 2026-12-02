# Aegis attestation format

<!-- SPDX-License-Identifier: Apache-2.0 -->
_This specification is licensed under the [Apache License 2.0](../LICENSE-APACHE-2.0)._

This document specifies the evidence format Aegis-PQC produces today, so that
anyone can write an independent verifier. The reference verifier is
[`tools/aegis-verify.py`](../tools/aegis-verify.py): a single file that needs only `pqcrypto`.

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
- **Scope document.** The pilot allow-list (`aegis/scope/pilot-v1.json` by default). Every key is meaningful, and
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
