# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/) (pre-1.0: minor versions may break).

## [Unreleased]

### Added
- Go and Rust patches no longer need to edit manifests. When a patch declares an allowlisted dependency in
  `new_dependencies` that `go.mod` / `Cargo.toml` does not require, Aegis runs `go get <pkg>@<version>` /
  `cargo add <crate>@<version>` in the dependency phase. That step sees only the repository's manifest and
  lockfile plus a stub, never model code.
  - The resulting manifest diff is re-checked with the patch applier's manifest rules.
  - The change is recorded as `dependency_change` on the item and in its attestation record.
  - Any failure HOLDs with the reason.
  - `go.mod` / `Cargo.toml` are now part of the patch context.
- Stable finding IDs (`aegis/findings.py`): hash of rule, path, enclosing symbol, normalized code text and an
  ordinal. Every finding also carries `symbol`, `matched_text`, `evidence` and `context_flags`. Detection is unchanged.
- Remediation policies declare their preconditions: accepted rules, languages, required evidence, forbidden context
  and exact patterns. The orchestrator HOLDs ineligible items before any model call.
- A versioned pilot scope allow-list (`aegis/scope/pilot-v1.json`) is loaded by default.
  - `aegis remediate --scope FILE` selects another scope file.
  - `aegis remediate --scope-override REASON` lets an out-of-scope item proceed; the reason is logged and signed.
- Generated `docs/PILOT-SCOPE.md` and `docs/PILOT-REPORT-TEMPLATE.md`.
- Bundle format 1.2 (proposed): signed `eligibility` (finding IDs, policy definition hash, scope hash and override).
  - The Python verifier accepts it and adds `--allow-scope-override` and `--require-scope`.
  - Unknown bundle versions now fail.

### Changed
- Patches that change or remove any code finding outside their work item are rejected and retried.
- The planner reports unplanned findings with reasons and plans unsupported languages, which then HOLD visibly.

## [0.9.0] - 2026-12-01

### Security (breaking)
- Bundle format 1.0: the ML-DSA-65 signature covers the whole canonical bundle
  (verdict, mutation gate, hashes, version, time), not only the Merkle root.
- Verifiers require a pinned signer fingerprint (`--trust` / `AEGIS_TRUSTED_KEYS`);
  embedded public keys are never trusted on their own.
- RFC 6962 Merkle tree (leaf/node domain separation, no odd-node duplication);
  a verifier check that could never fail was removed.
- Re-anchor records bind evidence hash, time and label into the signed payload;
  both FIPS 204 and FIPS 205 keys must be pinned.
- `aegis scan` attests an inventory only and can never say SHIP; unsigned bundles never say SHIP.
- Keys are created only by `aegis keygen`, atomically with mode 0600, under `$AEGIS_HOME`.
- Generated code: ML-DSA/ML-KEM keys persist alongside classical keys, strict
  hybrid signature length checks, separate ML-DSA seeds in Go/Rust, an
  X-Wing-ordered key-exchange combiner.
- AWS KMS: default algorithm `ML_DSA_SHAKE_256`, DER public keys parsed.
- GitHub Action: scans the caller's workspace, inputs passed via env, installed console script.

### Added
- `aegis keygen [--show]`, CI workflow, `pyproject.toml`, non-root Docker image,
  adversarial trust-model tests and community files.
- Licensing: the engine is source-available under BSL 1.1 (each version becomes Apache-2.0
  after four years); the verifier and attestation format spec are Apache-2.0.

### Removed
- Simulated mutation gate. Pre-1.0 sample bundles under `reports/` (they do not verify under format 1.0).

## [0.8.0]
- Standalone verifier `tools/aegis-verify.py`; Python AST scan pass; `aegis map`
  call graph with blast-radius ranking; pluggable signer with AWS KMS backend;
  Dockerfile and composite GitHub Action; `aegis bench`.

## [0.7.0]
- `aegis dashboard`: self-contained client dashboard plus CycloneDX CBOM with
  topology-ranked transition order.

## [0.6.0]
- FIPS 205 SLH-DSA for long-lived signatures; standards registry; `aegis reanchor`.

## [0.5.0]
- Trust-now-forge-later (TNFL) risk axis alongside harvest-now-decrypt-later (HNDL).

## [0.4.0]
- `PY-X25519-001` (hybrid ML-KEM-768) and `GO-ED25519-001` patterns; differential fuzz harness.

## [0.3.0]
- Rust scanner port; `RS-ED25519-001` pattern.

## [0.2.0]
- End-to-end slice: scan, refactor `PY-ED25519-001`, differential tests, real mutation gate, signed bundle.

## [0.1.0]
- Inventory scanner, migration planner, attestation bundle.

[0.9.0]: https://github.com/exocognosis/aegis-pqc/releases/tag/v0.9.0
