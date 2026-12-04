# Staged Wire-Compatibility Rollout Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or
> superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make every Python `ED25519 -> HYBRID-ED25519-MLDSA65` patch safe to deploy in any order, through a staged
mode setting whose logic lives in an Aegis-vendored helper, checked by a shape check and new mutants, and recorded
in signed bundle format 1.3.

**Architecture:**
- A byte-pinned helper file, `aegis_pqc_rollout.py`, holds every mode decision and the hybrid encoding. Aegis
  copies it into the patched tree, and the model (or the template) only wires keys into it.
- Deterministic checks prove the wiring:
  - `rollout_shape.py` checks the shape, like `wire_contract.py` does;
  - the `pin-mode` and `drop-pqc-sign` mutants prove the tests cover it.
- The strategy (`staged` | `cutover`) goes into the policy definition hash and into a new signed `rollout` field.

**Tech Stack:** Python 3.11+, `ast`, pytest, `pqcrypto` (ML-DSA-65), `cryptography` (Ed25519).

**Spec:** `docs/superpowers/specs/2026-12-04-wire-compat-rollout-design.md` (read it first; sections are cited as §N).

## Global Constraints

- Mode setting `AEGIS_PQC_SIGNATURE_MODE`; modes exactly `("classical", "accept-both", "sign-hybrid", "hybrid-only")`; default `"accept-both"`.
- Peer key setting `AEGIS_PQC_PEER_KEYS`: JSON `{"<ed25519 public key hex>": "<ML-DSA-65 public key hex>"}`.
- Hybrid encoding unchanged: `b"AEGIS-HYBRID-1" + struct.pack(">H", len(ed_sig)) + ed_sig + ml_sig`.
- A mode value that is not one of the four (including `""`) raises `ValueError` at every `mode()` call.
- A signature with the hybrid prefix is verified as hybrid only. It is never retried as classical.
- Bundle format `"1.3"` is additive: 1.0–1.2 bundles keep verifying unchanged.
- Strategy default `staged`; `--rollout cutover` = today's code path, recorded as `{"strategy": "cutover"}`.
- Go/Rust items always record `{"strategy": "cutover"}`.
- Scope only Python; `pilot-v2.json` stays loadable; new default `pilot-v3.json`.
- No change to `wire_contract.py` behaviour (only new regression tests).
- Changelog: add `changes/wire-compat-rollout.added.md` (fragment rules in `changes/README.md`); never edit `CHANGELOG.md`.
- Run tests with `.venv/bin/python -m pytest` from the main checkout's venv (`../../../.venv/bin/python` from a worktree).

## Review Focus

1. **The mode environment variable is set but empty, or has surrounding whitespace** (`"accept-both "`). Expected:
   `ValueError`, with no stripping and no falling back to the default. Pinned in Task 1.
2. **A hybrid-prefixed signature with a valid Ed25519 half and a garbage ML-DSA half**, in `accept-both`. Expected:
   rejected; neither half alone is enough. Pinned in Task 1.
3. **The peer-key file is missing, unreadable, or not valid JSON.** Expected: treated as "no key" in `classical` and
   `accept-both`, and `RolloutConfigError` in `sign-hybrid` and `hybrid-only`, never an unhandled exception from
   `verify`. Pinned in Task 1.
4. **A patched module imports the helper under an alias** (`import aegis_pqc_rollout as r`). Expected: the shape
   check and the `pin-mode` mutants still find the calls. Pinned in Tasks 4 and 5.
5. **A model diff creates or edits `aegis_pqc_rollout.py`, including at a different path.** Expected: the guard
   rejects it with a clear error. Pinned in Task 3.

---

### Task 1: The vendored rollout helper

**Files:**
- Create: `aegis/data/aegis_pqc_rollout.py`: the helper source, copied byte for byte into patched trees. It is
  stdlib-only at import time; it uses no `pqcrypto` itself, because callers pass in callables.
- Create: `aegis/rollout_helper.py`: Aegis-side access to that source.
- Test: `tests/test_rollout_helper.py`

**Interfaces:**
- Produces, in `aegis/data/aegis_pqc_rollout.py`:
  - constants `HELPER_VERSION = "1"`, `SETTING`, `PEER_KEYS_SETTING = "AEGIS_PQC_PEER_KEYS"`, `MODES`,
    `DEFAULT`, `PREFIX = b"AEGIS-HYBRID-1"`;
  - `class RolloutConfigError(Exception)`;
  - `mode() -> str`;
  - `sign(mode: str, payload: bytes, sign_classical: Callable[[bytes], bytes], sign_pqc: Callable[[bytes], bytes]) -> bytes`;
  - `verify(mode: str, payload: bytes, signature: bytes, verify_classical: Callable[[bytes, bytes], bool], verify_pqc: Callable[[bytes, bytes], bool] | None) -> bool`.
    The callables take `(signature_part, payload)`. `verify_pqc=None` means no PQC key is available;
  - `peer_pqc_key(ed25519_public_key: bytes) -> bytes | None`.
- Produces, in `aegis/rollout_helper.py`:
  - `FILENAME = "aegis_pqc_rollout.py"`;
  - `source() -> str`;
  - `SHA3: str`, the hex SHA3-256 of `source().encode()`, computed at import;
  - `install(tree: str, rel_dir: str) -> str`, which writes the file and returns its tree-relative path;
  - `intact(tree: str, rel_path: str) -> bool`.

- [ ] **Step 1: Write the failing tests** (`tests/test_rollout_helper.py`).
  - Load the helper with `importlib` from `aegis/data/aegis_pqc_rollout.py`.
  - Use real Ed25519 (`cryptography`) and ML-DSA-65 (`pqcrypto.sign.ml_dsa_65`) keys in a fixture.
  - Tests:
    - `test_mode_default_when_unset` (monkeypatch delenv) → `"accept-both"`
    - `test_mode_rejects_bad_values` parametrized over `["", "accept-both ", "ACCEPT-BOTH", "hybrid", "cutover"]` → `ValueError`
    - `test_sign_matrix`: `classical` and `accept-both` give exactly the Ed25519 signature (64 B); `sign-hybrid` and `hybrid-only` start with `PREFIX`, and `len == 14 + 2 + 64 + 3309`
    - `test_verify_matrix`: parametrize mode × {classical sig, hybrid sig}, expecting
      `{classical: (True, False), accept-both: (True, True), sign-hybrid: (True, True), hybrid-only: (False, True)}`
    - `test_hybrid_never_retried_as_classical`: a hybrid sig whose ML half is corrupted, a sig of `PREFIX + ed_sig` only, and `PREFIX` stripped back to `ed_sig` inside a hybrid-length blob all return `False` in every mode that accepts hybrid. Also: `verify_classical` is never called when the signature starts with `PREFIX` (spy callable)
    - `test_truncated_and_length_confused` parametrize: the len field says 0, 63, 65 or 65535, or the blob is cut at 15 bytes → `False`, no exception
    - `test_verify_bad_mode_raises` → `ValueError`
    - `test_missing_pqc_key`: `verify_pqc=None` → a hybrid sig is `False` in `classical`/`accept-both`; `RolloutConfigError` in `sign-hybrid`/`hybrid-only`
    - `test_peer_pqc_key_file`: a valid file maps; unset env → `None`; missing file, bad JSON or a non-dict → `None` (no raise)
    - `test_install_and_intact` (tmp_path): `install` writes the bytes and `intact` is True; edit one byte → False; `SHA3 == sha3_256(source().encode()).hexdigest()`

- [ ] **Step 2: Run them to make sure they fail.**
  Run: `../../../.venv/bin/python -m pytest tests/test_rollout_helper.py -q`
  Expected: errors, because the module doesn't exist.

- [ ] **Step 3: Implement the two files.**
  - In `classical` mode `verify` rejects every `PREFIX` signature without parsing it.
  - Parse `u16` with `struct.unpack(">H", ...)` and require `len(sig) >= 16 + n` and `n == 64`.
  - Read the peer file freshly on each call to `peer_pqc_key`, with no caching, so that changing the file takes
    effect.

- [ ] **Step 4: Run the tests to make sure they pass.** Same command. Expected: all pass.

- [ ] **Step 5: Commit.** `git add aegis/data/aegis_pqc_rollout.py aegis/rollout_helper.py tests/test_rollout_helper.py && git commit -m "rollout: vendored staged-mode helper with exhaustive tests"`

### Task 2: Strategy in scope, policy definition, Orchestrator and CLI

**Files:**
- Create: `aegis/scope/pilot-v3.json`, a copy of v2 with `"version": "3"` and `"rollout": "staged"` on the policy
  entry.
- Modify: `aegis/scope/__init__.py`:
  - `_POLICY_KEYS` gets an optional `"rollout"` (v1/v2 entries without it stay valid), whose value must be in
    `{"staged", "cutover"}`;
  - `DEFAULT_SCOPE` becomes `pilot-v3.json`;
  - add `Scope.rollout(policy_id) -> str`, returning `"cutover"` when the entry has no key.
- Modify: `aegis/remediate/workitems.py:119`: `policy_definition(p, language, rollout: str = "cutover") -> dict`
  always adds `"rollout": rollout` (spec §6: the strategy is bound into the hash either way). Every policy hash
  changes once, so update the tests that pin a policy hash.
- Modify: `aegis/remediate/orchestrator.py`:
  - `Orchestrator.__init__(..., rollout: str | None = None)`, where `None` means take it from the scope;
  - add `_strategy(w: WorkItem) -> str`, which returns `"cutover"` for any language other than Python, and
    otherwise the override or the scope value;
  - pass it into the `policy_definition` call at line 314 and into the eligibility policy hash.
- Modify: `aegis/cli.py` `remediate_cmd`: `--rollout {staged,cutover}`, with help text "default: from scope
  (staged in pilot-v3)".
- Test: `tests/test_rollout_strategy.py`

**Interfaces:**
- Produces: `Scope.rollout(policy_id: str) -> str`; `Orchestrator._strategy(w) -> "staged" | "cutover"`;
  `policy_definition(p, language, rollout="cutover")`.

- [ ] **Step 1: Failing tests.**
  - `test_v3_is_default_and_staged`: `scope.load().rollout("ED25519 -> HYBRID-ED25519-MLDSA65") == "staged"`.
  - `test_v2_entry_without_rollout_is_cutover`.
  - `test_bad_rollout_value_rejected`: `ScopeError`.
  - `test_policy_definition_hash_differs_by_strategy`: the staged and cutover hashes differ, and both dicts carry
    `"rollout"`.
  - `test_go_item_is_always_cutover`: a stub WorkItem with language `"Go"` and `rollout="staged"` gives
    `"cutover"`.
  - `test_cli_rollout_flag_parses`.
- [ ] **Step 2:** Run `../../../.venv/bin/python -m pytest tests/test_rollout_strategy.py -q`. Expected: FAIL.
- [ ] **Step 3: Implement as in Files.**
- [ ] **Step 4: Run the new tests and the whole suite.** `../../../.venv/bin/python -m pytest -q -x`. Expected:
  pass. Fixtures that pinned a v2 scope hash may need `--scope pilot-v2.json`, or a hash update where the test is
  about the default scope. Update only those and say which in the commit message.
- [ ] **Step 5: Commit.**

### Task 3: Install the helper, guard it, tell the model

**Files:**
- Modify: `aegis/remediate/orchestrator.py`: for staged Python items, before the first attempt:
  - `rel = rollout_helper.install(tree, <dir of the first migrated finding's file>)`;
  - record `it.rollout_helper = rel`;
  - after the last attempt, `if not rollout_helper.intact(tree, rel)`: HOLD `"rollout shape: helper file modified"`.
- Modify: `aegis/remediate/patch.py:86`: any diff path whose basename is `aegis_pqc_rollout.py` is an error,
  `"the rollout helper is provided by Aegis and may not be changed: <p>"`. This covers create, edit and delete, at
  any path.
- Modify: `aegis/inference/port.py`:
  - `PatchRequest` gains `rollout: dict | None = None`, with keys `strategy`, `helper_path`, `import_line`;
  - the user message renders it when present;
  - `SYSTEM_PROMPTS["propose_patch"]` gets a staged variant: `SYSTEM_PROMPTS_STAGED = {"propose_patch": ...}`,
    chosen when `req.rollout` is set. The text follows spec §3/§3a: wire via `rollout.sign`/`rollout.verify` with
    `rollout.mode()`, lazy key, `pqc_public_key_bytes()`, peer keys via `peer_pqc_key` or an optional constructor
    kwarg, and tests that set `AEGIS_PQC_SIGNATURE_MODE` with `monkeypatch.setenv` over all four modes. The
    existing side-channel paragraph stays verbatim.
- Modify: `aegis/inference/port.py` `TestRequest`: the same `rollout` field, and the `propose_tests` text requires
  per-mode tests when it is set.
- Test: `tests/test_rollout_install.py`

**Interfaces:**
- Consumes: Task 1 `rollout_helper.install/intact/FILENAME`; Task 2 `_strategy`.
- Produces: `ItemRun.rollout_helper: str | None`; `PatchRequest.rollout`. The `import_line` value is
  `from . import aegis_pqc_rollout as rollout` when the target dir has `__init__.py`, and otherwise
  `import aegis_pqc_rollout as rollout`.

- [ ] **Step 1: Failing tests.**
  - `test_guard_rejects_helper_edit` parametrized over the diff creating `pkg/aegis_pqc_rollout.py`, editing it,
    and creating `other/aegis_pqc_rollout.py`. `patch.check(...).errors` contains "rollout helper".
  - `test_staged_request_carries_rollout`: build the request for a staged item and assert
    `req.rollout["helper_path"]` ends with `aegis_pqc_rollout.py`, and that the rendered user message contains the
    import line.
  - `test_cutover_request_has_no_rollout`.
  - `test_import_line_package_vs_flat` (tmp_path).
- [ ] **Step 2:** Run. Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4:** Run the new tests and `tests/test_rule_first.py tests/test_wire_contract.py`. Expected: pass.
- [ ] **Step 5: Commit.**

### Task 4: Rollout shape check

**Files:**
- Create: `aegis/remediate/rollout_shape.py`
- Modify: `aegis/remediate/orchestrator.py`: add `_rollout_shape_hold(pre, tree, w, it) -> bool`, called right
  after `_side_channel_hold` for staged Python items, and recording `it.rollout_shape = {"checked": True, "problems": [...]}`.
- Test: `tests/test_rollout_shape.py`, plus two cases added to `tests/test_wire_contract.py`.

**Interfaces:**
- Produces:
  - `@dataclass(frozen=True) class ShapeProblem: file: str; function: str; line: int; reason: str`;
  - `check(pre: str, tree: str, helper_rel: str, migrated: dict[str, set[str]]) -> list[ShapeProblem]`, where
    `migrated` maps each file to the names of the functions that held a migrated finding in the pristine tree;
  - `hold_reason(problems) -> str`, prefixed `"rollout shape: "`.
- Rules (spec §4), each with its own `reason`:
  1. `"helper missing or modified"`;
  2. a function in `migrated` that held a classical `.sign(` lacks a helper `sign` call (the same for `verify`);
  3. a PQC sign or verify call (`wire_contract.PQC_NAME` on the call name) outside a lambda, nested def, or
     module/class function passed as the `sign_pqc`/`verify_pqc` argument of a helper call;
  4. a helper `sign`/`verify` call whose `mode` argument is not a helper `mode()` call.
- Helper references resolve through `import aegis_pqc_rollout [as X]`, `from . import aegis_pqc_rollout [as X]`
  and `from .aegis_pqc_rollout import sign, verify, mode`.

- [ ] **Step 1: Failing tests.** In `test_rollout_shape.py`, each builds a tiny pristine tree and patched tree in
  tmp_path:
  - `test_staged_shape_passes` (also with an alias `as r`)
  - `test_missing_helper_call_flagged`
  - `test_pqc_call_outside_helper_flagged`
  - `test_hardcoded_mode_flagged` (`rollout.sign("hybrid-only", ...)`)
  - `test_modified_helper_flagged`

  Add to `test_wire_contract.py`:
  - `test_staged_shape_not_side_channel`: the original field is fed by `rollout.sign(...)`; `check` returns `[]`
  - `test_side_channel_alongside_staging_still_holds`: one `SideChannel`
- [ ] **Step 2:** Run. Expected: FAIL.
- [ ] **Step 3: Implement.** Use `ast` per function, mirroring `wire_contract._functions`-style traversal. Anything
  unparsable is unchecked and not a problem, as in `wire_contract`.
- [ ] **Step 4:** Run. Expected: pass.
- [ ] **Step 5: Commit.**

### Task 5: `pin-mode` and `drop-pqc-sign` mutants

**Files:**
- Modify: `aegis/remediate/mutants.py` `_python_mutants` and its module docstring operator list.
- Test: `tests/test_rollout_mutants.py`

**Interfaces:**
- Produces: operators `"pin-mode"` and `"drop-pqc-sign"` in `Mutant.operator`.
  - `pin-mode`: for each helper `mode()` call on an added line (same alias resolution as Task 4), one mutant per
    *other* mode, replacing the call with the string literal. Description: ``pin `mode()` to "<m>"``.
  - `drop-pqc-sign`: each PQC-named call containing `sign` (not `verify`) on an added line becomes `b""`.
- Check the mutant cap in `generate()`. If `pin-mode` would push a fixture over it, raise the cap only for these
  ops; dropping them silently is not acceptable.

- [ ] **Step 1: Failing tests.**
  - `test_pin_mode_generates_three_per_site`: one `rollout.mode()` → 3 mutants whose sources contain each other
    literal.
  - `test_pin_mode_alias`: with `import aegis_pqc_rollout as r`, the `r.mode()` call is found.
  - `test_drop_pqc_sign`: `ml_dsa_65.sign(sk, m)` → `b""`.
  - `test_no_pin_mode_without_helper`: cutover-shaped code → none.
- [ ] **Step 2:** Run. Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4:** Run with `tests/test_seed_mutants.py`. Expected: pass.
- [ ] **Step 5: Commit.**

### Task 6: Staged template for `PY-ED25519-001`

**Files:**
- Modify: `aegis/refactor.py:37`: `refactor_py_ed25519(src_dir, out_dir, staged: bool = False)`. When staged:
  - the generated `token_service.py` wires `sign`/`verify` through the helper, with a lazy ML-DSA key,
    `pqc_public_key_bytes()` and an optional `pqc_public_key=None` kwarg;
  - the helper itself is installed by the orchestrator (Task 3), not by the template.

  The cutover output stays byte-identical.
- Modify: `aegis/hybrid_template.py`: only if the staged signer needs a variant. Keep `HYBRID_SIGNER` unchanged
  for cutover.
- Modify: `aegis/remediate/rule_first.py` `_py_ed25519` / `candidate`: pass `staged` from the item strategy.
- Test: extend `tests/test_rule_first.py`.

- [ ] **Step 1: Failing tests.**
  - `test_staged_template_passes_shape_and_kills_mutants`: run `candidate(...)` on `examples/py-token-service`
    with staged, install the helper, then `rollout_shape.check(...) == []`, and `mutants.generate` includes
    `pin-mode`.
  - `test_cutover_template_unchanged`: the hash of the output equals today's.
- [ ] **Step 2:** Run. Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `tests/test_rule_first.py`, plus an end-to-end `aegis remediate examples/py-token-service --out <tmp> --sandbox none --allow-unsandboxed --answers <empty dir>`.
  Expected: the template item SHIPs with all mutants killed. Use a temp `AEGIS_HOME`.
- [ ] **Step 5: Commit.**

### Task 7: Signed rollout record, run record, PR section

**Files:**
- Create: `aegis/remediate/rollout_record.py`
- Modify:
  - `aegis/attest.py`: `BUNDLE_VERSION_ROLLOUT = "1.3"`; `bundle(..., rollout: dict | None = None)`, where a
    non-None value sets the version to 1.3 and `body["rollout"] = rollout`;
  - `aegis/remediate/orchestrator.py`: pass the record to `attest.bundle` at line 308, add `"rollout"` to the item
    run record, append the PR section in `_describe`, and print the one-time notice from `run()` when any staged
    item SHIPs;
  - `docs/ATTESTATION-FORMAT.md`.
- Test: `tests/test_rollout_record.py`

**Interfaces:**
- Produces:
  - `record(strategy: str, helper_rel: str | None) -> dict`. For staged it returns exactly the §6 JSON shape,
    with `helper = {"file": helper_rel, "version": HELPER_VERSION, "sha3": rollout_helper.SHA3}` and the
    `steps`/`risks` text copied verbatim from §6, including the edited step 2. For cutover it returns
    `{"strategy": "cutover"}`;
  - `pr_section(rec: dict) -> str`, Markdown starting `## Rollout`;
  - `NOTICE = "Staged rollout: a SHIP at the default mode (accept-both) means no PQC protection until signers move to sign-hybrid."`

- [ ] **Step 1: Failing tests.**
  - `test_staged_record_shape`: the keys and `protection_at_default == "none"`.
  - `test_cutover_record`.
  - `test_bundle_13_signed_and_verifies`: sign with a temp key, then `tools/aegis-verify.py` `verify` → OK and
    `bundle_version == "1.3"`.
  - `test_bundle_without_rollout_stays_12`.
  - `test_pr_section_lists_steps_and_size_risk`: contains `"3.4 KB"` and `"AEGIS_PQC_SIGNATURE_MODE"`.
- [ ] **Step 2:** Run. Expected: FAIL. (`test_bundle_13...` fails until Task 8 adds 1.3 to the verifier. Write
  Task 8 Step 3's one-line `KNOWN_VERSIONS` change here if you want this task green alone.)
- [ ] **Step 3: Implement.**
- [ ] **Step 4:** Run with `tests/test_verify_examples.py`. Expected: pass.
- [ ] **Step 5: Commit.**

### Task 8: Verifier: format 1.3 and `--require-rollout`

**Files:**
- Modify: `tools/aegis-verify.py`:
  - `KNOWN_VERSIONS = ("1.0", "1.1", "1.2", "1.3")`;
  - in `main`, `--require-rollout staged|cutover|any`;
  - in `_policy`, `checks["policy_rollout"]`. For `any`, a `rollout` field must be present. For `staged` or
    `cutover`, its `strategy` must equal the value. A bundle older than 1.3 fails only this check;
  - document the flag in the docstring's relying-party list.
- Test: extend `tests/test_verify_policy.py`.

- [ ] **Step 1: Failing tests.** `test_require_rollout` parametrized over
  (record staged / cutover / absent) × (flag staged / cutover / any), with the expected truth table.
  Also `test_12_bundle_still_verifies_without_flag`.
- [ ] **Step 2:** Run. Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4:** Run `tests/test_verify_policy.py tests/test_verify_malformed.py`. Expected: pass.
- [ ] **Step 5: Commit.**

### Task 9: MCP surface

**Files:**
- Modify: `aegis/mcp_server.py`.
  - Whatever tool returns the patch request or task to the agent includes `PatchRequest.rollout` and the staged
    instructions.
  - The server-side `rollout` comes from server configuration (a `--rollout` server flag, default from scope),
    never from a tool argument.
- Modify: `docs/MCP.md` (one paragraph).
- Test: extend the existing MCP tests (`tests/test_mcp_server.py`).

- [ ] **Step 1: Failing tests.**
  - `test_mcp_task_includes_rollout`.
  - `test_mcp_tool_args_cannot_select_cutover`: passing `rollout="cutover"` in any tool's arguments is rejected
    as an unknown argument, or ignored.
- [ ] **Step 2:** Run. Expected: FAIL.
- [ ] **Steps 3–4: Implement, then run.** Expected: pass.
- [ ] **Step 5: Commit.**

### Task 10: Fixtures and the new `staged_services` fixture

**Files:**
- Modify the reference tests: `tests/fixtures/remediation/{token,webhook,config_alg,decoy_hmac,keyfile_pem}/reference_tests.py`.
  The classical-rejection tests set `AEGIS_PQC_SIGNATURE_MODE=hybrid-only` with `monkeypatch.setenv`.
- Modify the acceptance tests: `tests/fixtures/remediation/{token,config_alg,jwt_eddsa,keyfile_pem,ledger_multi,decoy_hmac}/acceptance/test_acceptance.py`.
  - classical rejection → `hybrid-only`;
  - hybrid emission → `sign-hybrid`;
  - add `test_accept_both_accepts_both_kinds`.
  - Leave `kex_channel`, `go_token` and `rs_token` untouched.
- Modify the `after/` trees of the same Python fixtures to the staged shape. Each includes `aegis_pqc_rollout.py`,
  which must equal `rollout_helper.source()`; a test asserts this.
- Modify `config_alg/expected.json`'s `"why"`: "...in sign-hybrid and hybrid-only...".
- Create `tests/fixtures/remediation/staged_services/`:
  - layout: `before/signer/service.py` (holds a key, `sign`) and `before/verifier/service.py`
    (`__init__(self, public_key)`, `verify`);
  - acceptance tests: (a) signer unpatched with verifier patched at default, (b) the reverse, then (c) advance in
    §6 order with the peer-key file written to tmp_path, asserting that every step verifies, and that
    `hybrid-only` rejects a classical signature;
  - plus `expected.json` (SHIP) and `after/`.
- Test: `tests/test_fixture_after_trees.py`, which runs each Python fixture's acceptance against its `after/`
  tree, if that test doesn't already exist. Check `tests/` for an existing runner first and extend it.

- [ ] **Step 1: Make the test edits first,** then run the fixture runner against today's `after/` trees. Expected:
  FAIL, because the old trees are not staged.
- [ ] **Step 2: Update the `after/` trees** and run again. Expected: pass.
- [ ] **Step 3: Run the whole suite:** `../../../.venv/bin/python -m pytest -q`. Expected: pass.
- [ ] **Step 4: Commit.**

### Task 11: Docs, changelog fragment, requalification hand-off

**Files:**
- Modify:
  - `docs/INFERENCE.md`: step 5 wording, a new shape-check step, the mutant list, a Rollout section, and the
    qualification paragraph saying the 13/14 baseline predates staged rollout and is superseded until it is
    rerun;
  - `docs/PILOT-RUNBOOK.md:273`: the staged procedure, plus new HOLD rows for every `rollout shape:` reason and
    the helper-guard error;
  - `docs/PILOT-SCOPE.md`: v3;
  - `docs/ROADMAP.md`: tick "dual-accept windows"; leave negotiation and cross-service sequencing open;
  - `docs/MEASUREMENTS.md`: note.
- Create: `changes/wire-compat-rollout.added.md`, and `changes/wire-compat-rollout.changed.md` for the default
  scope v3 and the bundle format 1.3.
- [ ] **Step 1:** Write the docs. Run `python tools/changelog.py check`. Expected: `2 fragment(s) OK` (plus any
  others already present).
- [ ] **Step 2: Commit.**
- [ ] **Step 3: Requalification hand-off (not run by the implementer).**
  - `aegis qualify --out out/qualify-staged --answers <new dir>` writes 15 fixtures' request files.
  - Answering them needs a fresh model conversation per request, or a live provider run, which is the
    maintainer's spend decision.
  - Report the command and the number of pending requests in the final summary.
