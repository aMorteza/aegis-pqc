# Staged wire-compatibility rollout: design

Status: draft for approval, 2026-12-04. Gap A1 from the project overview.

## Why

Aegis wants to carry a PQC migration end to end with minimal human work. Today the last mile is unsafe. An
`ED25519 -> HYBRID-ED25519-MLDSA65` patch is a **hard cutover**: the existing signature field carries the hybrid
encoding at once, and verify requires both halves to check out. The policy text ([port.py:118](../../../aegis/inference/port.py))
and the template (`aegis/hybrid_template.py`) both work this way. So deploying a SHIP'd patch breaks two things:

- every verifier that hasn't been updated (another service, a partner's client, a mobile app);
- every classical signature already in circulation, such as unexpired tokens issued before the deploy.

[PILOT-RUNBOOK.md:273](../../PILOT-RUNBOOK.md) leaves rollout to the operator and calls it out of scope. This design
makes every signature patch safe to deploy as is. It also records, in signed form, how to advance it to full hybrid
protection.

## Goals

1. A SHIP'd signature patch can be deployed to any service in any order without breaking existing signers,
   verifiers or signatures in flight.
2. Reaching full hybrid protection takes configuration changes only. No second code change is needed.
3. Mode handling is decided deterministically, like the rest of Aegis. The model only wires keys into fixed code,
   and the gate proves the tests distinguish every mode.
4. The bundle and the PR state the rollout plan and the current protection level honestly. A SHIP at the default
   mode is labelled "no PQC protection active yet".
5. Existing guarantees stay intact: the side-channel check (`wire_contract.py`), declining pinned formats, the
   patch guard, and the 100 % mutant kill.

## Non-goals (this design)

- **Mapping or sequencing across services.** This covers which service verifies which signer, and ordering PRs and
  deploys. It depends on the multi-repo campaign work (gap A4) and builds on this design later.
- **Key-exchange rollout** (X25519 to hybrid KEM). Both peers must negotiate the change, which is a different
  mechanism. It is also not in the built-in scope today.
- **Go, Rust and other languages.** The built-in scope is Python only, and this design follows it.
- **Automatic mode advancement** by Aegis or by the service. A person changes the setting.
- **Per-key downgrade pinning** (for example, "after a hybrid signature from key K, reject classical ones from K").
- **The cleanup patch** that removes the classical paths once every service runs `hybrid-only`. It is listed as
  phase 2 below and is not built here.
- **Configuration systems other than two environment variables**: the mode, and a verifier's peer-key file
  (section 3a).

## Anti-goals (a failure even if it works)

- A signature tagged hybrid is ever accepted on its classical half alone. Downgrade by stripping the prefix must be
  impossible.
- An unknown, misspelt or empty mode value silently falls back to a mode. It must fail closed at the point of use.
- A bundle or PR that implies PQC protection is active while the deployment is still in `classical` or
  `accept-both`.
- Weakening `wire_contract.py` to make room for this. Staging keeps the original field. A new sibling field for the
  PQC signature still HOLDs.

## Approaches considered

| | Approach | Trade-off | Outcome |
|---|---|---|---|
| A | **Staged mode setting inside one patch** | One PR. Operations staff advance by changing configuration. The classical code stays until the cleanup patch. `accept-both` has a downgrade window, as every dual-accept window does. | **Chosen** by the user |
| B | Three patches per work item (dual-accept, switch signers, drop classical) | Each step's code is simpler. Three PRs per item, and nothing enforces their order. Poor fit for agentic operation. | Rejected |
| C | PQC signature in a new field, allowed for a limited time | Exactly the side-channel bypass `wire_contract.py` exists to stop | Rejected |

## Design

### 1. Modes

The user approved four modes:

| Mode | Signs | Accepts classical-only | Accepts hybrid | Purpose |
|---|---|---|---|---|
| `classical` | classical | yes | **no** | The code is deployed but behaves exactly as before the patch |
| `accept-both` (**default**) | classical | yes | yes | Verifiers learn hybrid; nothing breaks |
| `sign-hybrid` | hybrid | yes | yes | Signers emit hybrid; old signatures in flight still verify |
| `hybrid-only` | hybrid | **no** | yes | Full hybrid protection |

- "Accepts hybrid" means both halves verify. The hybrid encoding stays the existing one:
  `b"AEGIS-HYBRID-1" + u16 len(ed_sig) + ed_sig + ml_sig`, from `aegis/hybrid_template.py`. Existing hybrid
  signatures therefore stay valid.
- **Dispatch is on the prefix alone.** A signature that starts with the prefix is parsed and checked as hybrid,
  and nothing else. On any failure it is rejected. It is never retried as classical, whole or with the prefix
  removed.

The mode applies per process, to signing and verifying alike.

### 2. The vendored rollout helper (deterministic core)

All mode logic and encoding live in **one file that Aegis ships and copies into the patched tree byte for byte**.
The model writes none of it.

- The file is `aegis_pqc_rollout.py`, versioned, with its SHA3-256 pinned in Aegis. Its source lives under
  `aegis/data/` (or as a string constant, the way `hybrid_template.py` holds `HYBRID_SIGNER`).
- Its API, fixed:
  ```python
  SETTING = "AEGIS_PQC_SIGNATURE_MODE"
  MODES = ("classical", "accept-both", "sign-hybrid", "hybrid-only")
  DEFAULT = "accept-both"
  def mode() -> str                      # reads os.environ[SETTING]; absent -> DEFAULT; any other value,
                                         # including "", raises ValueError (fail closed, at every call)
  def sign(mode, payload, sign_classical, sign_pqc) -> bytes
  def verify(mode, payload, signature, verify_classical, verify_pqc) -> bool   # verify_pqc may be None (no key)
  def peer_pqc_key(ed25519_public_key) -> bytes | None   # AEGIS_PQC_PEER_KEYS file, section 3a
  class RolloutConfigError(Exception)
  ```
  The `sign_*` and `verify_*` arguments are callables supplied by the patched code. `verify` returns False and
  never raises for a bad signature. It does raise for a bad mode.
- Aegis's own test suite covers it exhaustively: mode by signature-kind matrix, prefix dispatch, the
  no-classical-retry rule, truncated and length-confused hybrid encodings, and fail-closed mode values. That is
  the single proof of the core, made once.
- **Placement.** Aegis writes the file into the tree before the model's first attempt, next to the first migrated
  module. It is in the same package, so an import in that package's style works. The prompt lists the file as
  provided and gives the import line to use.
- **The patch guard rejects any diff that touches the file.** After the final attempt, Aegis re-checks the file's
  hash against the pinned value, and a mismatch is a HOLD.

### 3. What the patch (model or template) does

- It keeps every existing public name, signature and type.
- `sign()` returns `rollout.sign(rollout.mode(), payload, <classical sign>, <ML-DSA sign>)`.
- `verify()` returns `rollout.verify(rollout.mode(), payload, sig, <classical verify>, <ML-DSA verify>)`.
- It loads or creates its own ML-DSA key pair through the same store as the existing key, as the current policy
  says, but **lazily**:
  - in `classical` mode nothing is read or written;
  - the key is created on first need: signing in `sign-hybrid` or `hybrid-only`, or exporting the public key;
  - so an `accept-both` deploy writes nothing to the store until an operator exports the key.
- It adds `pqc_public_key_bytes()` for operators to export and distribute the key. It creates the key if absent.
  `public_key_bytes()` keeps returning the raw Ed25519 bytes.
- It adds differential tests that set the mode through the environment variable (`monkeypatch.setenv`) and cover
  every mode.

The policy text in `port.py` changes to say this. The template (`PY-ED25519-001`, `aegis/hybrid_template.py`)
changes to emit the same shape.

### 3a. Verifiers of someone else's signatures: the peer-key file

Some verify-only classes receive the signer's Ed25519 public key, for example
`ledger_multi/before/ledger/verify.py` with `__init__(self, public_key)`. They also need that signer's ML-DSA public
key, and their callers must not change.

- The helper adds `peer_pqc_key(ed25519_public_key: bytes) -> bytes | None`.
  - It reads a JSON file named by a second setting, `AEGIS_PQC_PEER_KEYS`.
  - The file maps `{"<ed25519 public key hex>": "<ML-DSA-65 public key hex>"}`.
  - The lookup uses the Ed25519 key the verifier already holds.
- The patch may add an optional keyword argument to that constructor, for example
  `pqc_public_key: bytes | None = None`. Existing calls still work. When the argument is given, it takes precedence
  over the file.
- When the key is missing:
  - in `classical` or `accept-both`, hybrid signatures count as invalid and classical ones still verify. Nothing
    breaks, because signers are not hybrid yet;
  - in `sign-hybrid` or `hybrid-only`, `rollout.verify` raises `RolloutConfigError`. A misconfiguration is loud,
    never a silent reject or accept. The helper's own tests cover this.
- Advancing stays configuration only: deploy the file, then change the mode. Step 2 of the rollout record names
  the file setting.

### 4. Rollout shape check (new, deterministic)

`aegis/remediate/rollout_shape.py`, run beside `wire_contract.py` on the pristine and patched trees. Python only.

It HOLDs with `rollout shape: <reason>` when any of these holds:

- the vendored file is missing or its hash differs;
- a function that held a migrated classical `.sign`/`.verify` finding does not call `rollout.sign` or
  `rollout.verify` respectively;
- a PQC sign or verify call (the `PQC_NAME` names in `wire_contract.py`) sits outside a callable passed to
  `rollout.sign` or `rollout.verify`, which would bypass the mode;
- `rollout.mode()` is not what the mode argument receives (for example a hard-coded `"hybrid-only"`).

The exact matching rules are the builder's, within these requirements. They should be as conservative as
`wire_contract.py`: report only what it can see, and treat what it cannot see as unchecked, not as a pass.

### 5. Gate: new mutants

These are derived from the patched lines, as now, in `aegis/remediate/mutants.py`:

| Op | Mutation | Killed by a test that... |
|---|---|---|
| `pin-mode` | each `rollout.mode()` call becomes each other mode literal, one mutant per (site, mode) | ...shows a behaviour that differs between those two modes |
| `strip-pqc-verify` (existing) | applies to the ML-DSA verify callable | ...expects a tampered PQC half to be rejected |
| `drop-pqc-sign` | the ML-DSA sign callable returns `b""` | ...round-trips a hybrid signature in `sign-hybrid` or `hybrid-only` |

When every `pin-mode` mutant is killed, the tests have proven they tell all four modes apart at each site. That
is the deterministic "every mode is covered" check, with no static test analysis. The vendored file's own logic is
not mutated per patch, because Aegis's suite already proves it.

### 6. Signed rollout record: bundle format 1.3

A new signed top-level field, `rollout`, is added; the change is additive, so 1.2 bundles still verify:

```json
{"strategy": "staged",
 "setting": "AEGIS_PQC_SIGNATURE_MODE", "modes": ["classical","accept-both","sign-hybrid","hybrid-only"],
 "default": "accept-both", "protection_at_default": "none",
 "helper": {"file": "<path in tree>", "version": "1", "sha3": "<hex>"},
 "steps": [
   "Deploy this change to every signer and verifier (default accept-both: no behaviour change for classical).",
   "Publish each signer's ML-DSA-65 public key (pqc_public_key_bytes()) to every verifier of its signatures, via AEGIS_PQC_PEER_KEYS or the constructor argument.",
   "When every verifier runs accept-both and holds the key: set sign-hybrid on signers.",
   "When no classical signature still in circulation can be valid (longest token/signature lifetime has passed): set hybrid-only everywhere.",
   "Later: run the cleanup patch to remove the classical paths (phase 2)."],
 "risks": ["Signature size grows from 64 B to about 3.4 KB; check header, cookie and message size limits before sign-hybrid.",
           "In classical, accept-both and sign-hybrid, a classical-only signature is accepted (downgrade window)."]}
```

- **Cutover.** `--rollout cutover` keeps today's hard cutover, for services that sign and verify only for
  themselves and have no signatures in flight. **Staged is the default.**
  - Cutover is today's code path unchanged: today's prompt and template, with no helper, no shape check and no
    `pin-mode` mutants.
  - The policy definition hashed into the eligibility leaf carries `"rollout": "cutover"` instead of `"staged"`, so
    the signed evidence binds the strategy either way.
  - The bundle records `{"strategy": "cutover"}`. Go and Rust items are always cutover and record it explicitly:
    `--require-rollout staged` rejects them, while `any` or `cutover` accepts them.
- `tools/aegis-verify.py` gets a relying-party flag `--require-rollout staged|cutover|any`. With it set, a 1.2
  bundle (no record) fails that check only.
- `tools/aegis-verify.py` adds `"1.3"` to `KNOWN_VERSIONS`.
- **The Rust verifier (aegis-attest) is not part of this build.** That repository's push is waiting on the
  maintainer's approval. Until a follow-up there adds 1.3, it rejects 1.3 bundles, and the release notes say so.
- **Policy identity.** Scope `pilot-v3.json` adds `"rollout": "staged"` to the
  `ED25519 -> HYBRID-ED25519-MLDSA65` policy entry. The policy id stays the same; the policy definition, and so the
  eligibility leaf's policy hash, changes. `pilot-v2` stays loadable for replaying old runs.

### 7. PR text and run record

- Aegis appends a **Rollout** section to the PR description. It is generated from the rollout record, not by the
  model, so it is always accurate: the mode table, the steps, the size and downgrade risks, and the setting name.
- `remediation-run.json` carries the same record per work item.
- `aegis remediate` prints, once per run, that a SHIP at the default mode means "no PQC protection until signers
  move to sign-hybrid".

### 8. MCP

The `aegis mcp` tools tell the agent where the helper file is and how to use it, exactly as the prompt does.
`mcp-agent` patches go through the same shape check and mutants. No tool argument can select `cutover`; only the
operator's server configuration can.

## Changes to existing tests and evidence

Several existing hidden tests assert that classical signatures are rejected. Under the `accept-both` default they
would fail, so they must set the mode explicitly:

- **Reference tests.** `test_classical_only_*_rejected` in `tests/fixtures/remediation/{token,webhook,config_alg,decoy_hmac,keyfile_pem}/reference_tests.py`
  runs under `hybrid-only`.
- **Acceptance tests.** `tests/fixtures/remediation/*/acceptance/test_acceptance.py` for token, config_alg,
  jwt_eddsa, keyfile_pem, ledger_multi, decoy_hmac (not kex_channel: key exchange is out of scope, and its tests
  check X25519 shares, not signatures): classical-rejection assertions run under
  `hybrid-only`, hybrid-emission assertions under `sign-hybrid`, and a new assertion checks that `accept-both`
  accepts both kinds. `config_alg`'s "no configuration reaches a classical-only signature" holds in `sign-hybrid`
  and `hybrid-only`, and its `expected.json` text changes accordingly. Go and Rust fixtures are unchanged
  (cutover, out of this scope).
- **The fixtures' `after/` trees** move to the staged shape.
- **New fixture `staged_services`.** A signer service and a separate verifier service in one repository.
  Acceptance deploys the verifier patched and the signer unpatched, then the reverse, at the default mode, and
  asserts nothing breaks. It then advances the modes in the documented order.
- **`wire_contract.py` regression tests.**
  1. The staged shape, where the original field is fed by `rollout.sign`, passes.
  2. Staging plus a PQC signature in a new sibling field still HOLDs.
- **The template tests** for `PY-ED25519-001` cover the new shape.
- **Requalification.** The 13/14 baseline (2026-12-03) no longer applies, because prompts and fixtures change. The
  answer-book qualification has to be rerun for 15 fixtures, and the score republished with this caveat.
  `MEASUREMENTS.md` and `INFERENCE.md` are updated.

## Docs to update

- `INFERENCE.md`: step 5 ("rejection of classical-only input" now means in `hybrid-only`), a new step for the
  shape check, the mutant list, and the Rollout section.
- `PILOT-RUNBOOK.md:273`: replace "out of scope" with the staged procedure.
- `PILOT-SCOPE.md`: v3.
- `ATTESTATION-FORMAT.md`: 1.3 and `rollout`.
- `ROADMAP.md`: tick "dual-accept windows", and leave "negotiation" and cross-service sequencing open.

## Phase 2 (not in this build)

- **Cleanup.** `aegis remediate --rollout finalize` replaces the helper calls with hybrid-only code and removes the
  classical paths, gated as usual.
- **Cross-service sequencing** on top of A4: which verifiers must reach `accept-both` before which signers advance.

## Left to the builder

- The exact AST matching rules of `rollout_shape.py`, within section 4.
- Where the helper's source lives in the package, and how its pinned hash is tested.
- Import-line generation for the different package layouts. Absolute versus relative imports follow the migrated
  module's existing imports.
- The exact HOLD reason strings, which get added to the runbook's HOLD table.
- Whether `drop-pqc-sign` is redundant given `pin-mode` and the round-trip tests. Keep it unless it is provably
  equivalent on every fixture.
