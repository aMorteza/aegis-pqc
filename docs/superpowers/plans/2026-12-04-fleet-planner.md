# Fleet Planner Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add `aegis fleet`. It builds a cross-repository signer→verifier graph from a manifest plus confirmed
suggested edges, computes per-signer staged-rollout steps deterministically, opens the code, config and peer-key
pull requests through the operator's `gh`, and records state in a signed, hash-chained ledger. Entries that record
real-world facts need a passphrase-protected operator key.

**Architecture:** A new package `aegis/fleet/` with one module per responsibility:

- `manifest`, `operator_key`, `ledger` and `state` hold data and trust;
- `planner` is pure and has no I/O;
- `keys`, `discover`, `forge`, `config_edit` and `executor` do the work;
- the CLI (`aegis fleet …`) and the MCP tools are thin layers over `executor` and `planner`.

The per-repository work reuses the existing staged-rollout `Orchestrator` unchanged.

**Tech Stack:** Python ≥ 3.11 (`tomllib`), `cryptography` (scrypt, AES-GCM), `pqcrypto` (ML-DSA-65), the `gh` and
`git` CLIs, and pytest.

**Spec:** `docs/superpowers/specs/2026-12-04-fleet-planner-design.md`. Read it first; sections are cited as §N.

## Global Constraints

- **Manifest:** `aegis-fleet.toml`, `version = 1`, strict (unknown keys raise `ManifestError`). Fields exactly as
  in spec §1, plus `self_verifies` (bool, default `true` for signers) and `peer_keys_config`.
- **Modes and ranks:** `classical` < `accept-both` < `sign-hybrid` < `hybrid-only`. Every service starts at
  `classical`.
- **Ledger:** `<fleet-dir>/fleet-state.json`, append-only, hash-chained, every entry ML-DSA-65 signed. Exclusive
  file lock on write. Every fleet command verifies the ledger before acting and refuses on any failure.
- **Operator-only kinds:** `genesis`, `trust_update`, `edge_confirmed`, `edge_rejected`, `key_collected`,
  `mode_confirmed`, `override`. Only keys listed in `[ledger].operators` may sign them.
- **Writer kinds:** `edge_suggested`, `pr_opened`, `pr_merged`, `pr_closed`, `hold`. Only keys listed in
  `[ledger].writers` may sign them.
- **Operator key:** ML-DSA-65, private key sealed with scrypt (n = 2^17, r = 8, p = 1, 16-byte salt) →
  AES-256-GCM (12-byte nonce), stored in keystore file `operator-key.json` (0600).
- **Passphrase:** read only from an interactive prompt on a real TTY. No flag, environment variable or file.
- **Operator-only commands are CLI-only.** No MCP tool exposes them.
- `fleet next` is a dry run unless `--execute` is given, or the MCP server was started with `--fleet-execute`.
- **Branch names:** `aegis/<service>/pqc-staged`, `aegis/<service>/pqc-mode-<mode>`,
  `aegis/<service>/pqc-peer-keys`.
- **ML-DSA-65 public key length:** 1,952 bytes.
- Never use the operator's real `~/.aegis`. Tests use a temp `AEGIS_HOME`.
- **Changelog:** `changes/fleet-planner.added.md`. Never edit `CHANGELOG.md`.
- **Python for tests:** `../../../.venv/bin/python -m pytest` from the worktree.

## Review Focus

1. **A signer with zero confirmed verifiers but an open suggested edge.** Expected: blocked
   (`open suggested edge <V>`), never treated as "no verifiers, so it's free". Pinned in Task 4.
2. **The manifest's `[ledger]` table edited by hand to add a fingerprint.** Expected: every command refuses with a
   ledger-trust error until `fleet trust update` is signed by an existing operator. Pinned in Task 3.
3. **Running `next --execute` twice, or after a crash between pushing a branch and recording `pr_opened`.**
   Expected: no duplicate pull request; the existing pull request is found by branch name and recorded. Pinned in
   Task 8.
4. **A key rotation (a second `key add` for a signer) after a verifier's peer keys were confirmed.** Expected: the
   verifier shows `verifier <V> peer keys stale`, and the signer's `sign-hybrid` is blocked again. Pinned in Task 4.
5. **An operator-only command run with stdin not a TTY** (an agent's shell, CI). Expected: a clear error, no
   prompt, nothing written. Pinned in Task 2.

---

### Task 1: Manifest

**Files:**
- Create: `aegis/fleet/__init__.py` (empty), `aegis/fleet/manifest.py`
- Test: `tests/test_fleet_manifest.py`

**Interfaces:**
- Produces:
  - `class ManifestError(ValueError)`.
  - `@dataclass(frozen=True) Service`: `id: str`, `repo: str`, `path: str`, `language: str`,
    `roles: frozenset[str]`, `signer_ed25519_public_keys: tuple[str, ...]` (lowercase hex),
    `max_signature_lifetime_s: int`, `external_verifiers: str` (`"none" | "unknown" | "known"`),
    `self_verifies: bool`, `mode_config: dict | None` (`{"file", "key"}`), `peer_keys_config: dict | None`
    (`{"file"}`).
  - `@dataclass(frozen=True) Trust`: `verifier: str`, `signer: str`.
  - `@dataclass(frozen=True) Fleet`: `version: int`, `name: str`, `defaults: dict`,
    `services: dict[str, Service]`, `trust: tuple[Trust, ...]`,
    `ledger: dict` (`{"writers": [...], "operators": [...]}`).
  - `load(path: str) -> Fleet`.
  - `ledger_table_sha3(fleet: Fleet) -> str`: SHA3-256 of `aegis.attest.canonical_json(fleet.ledger)` with sorted
    lists.
  - `parse_duration(s: str) -> int`: accepts `\d+[smhd]`.

- [ ] **Step 1: Failing tests.**
  - `test_loads_spec_example`: the TOML from spec §1 plus a `[ledger]` table loads, and the field values match.
  - `test_unknown_key_rejected`: top level, `[[service]]`, `[[trust]]` and `[ledger]` are each checked. Raises
    `ManifestError` naming the key.
  - `test_trust_roles_checked`: a trust edge naming a missing service, or a service without the matching role,
    raises.
  - `test_duplicate_service_id_rejected`.
  - `test_signer_needs_keys_and_lifetime`: a signer missing `signer_ed25519_public_keys` or
    `max_signature_lifetime` raises.
  - `test_self_verifies_default`: a signer defaults to `True`, and it is `False` when set.
  - `test_parse_duration`: `"24h" == 86400`, `"30m" == 1800`, `"7d" == 604800`; `"1w"` raises.
  - `test_ledger_table_sha3_order_independent`.
- [ ] **Step 2:** Run `../../../.venv/bin/python -m pytest tests/test_fleet_manifest.py -q`. Expected: FAIL (import
  error).
- [ ] **Step 3: Implement** with `tomllib`. Validate exactly the spec §1 fields; `external_verifiers` defaults to
  `"none"`.
- [ ] **Step 4:** Run. Expected: PASS.
- [ ] **Step 5: Commit.**

### Task 2: Operator key

**Files:**
- Create: `aegis/fleet/operator_key.py`
- Modify: `aegis/cli.py` `keygen_cmd`: add the `operator` choice.
- Test: `tests/test_fleet_operator_key.py`

**Interfaces:**
- Produces:
  - `KEY_FILE = "operator-key.json"`.
  - `class OperatorKeyError(RuntimeError)`.
  - `keygen() -> str`: prompts for the passphrase twice, writes the sealed key through `keystore.write_new`, and
    returns the fingerprint (`keystore.fp(pk)`).
  - `public_key() -> bytes`, with no passphrase needed.
  - `fingerprint() -> str`.
  - `sign(message: bytes) -> tuple[str, str]`: prompts, unseals, signs, and returns
    `(fingerprint, signature_b64)`. The secret is dropped right after.
  - Prompt seam: `_prompt(label: str) -> str`. The default is `getpass.getpass` after checking
    `sys.stdin.isatty()`. If stdin is not a TTY it raises `OperatorKeyError("operator commands need an interactive terminal")`.
    Tests replace `operator_key._prompt` in-process. There is no CLI or environment path to it.
- Sealed record: `{"algorithm": "ML-DSA-65", "key_id", "created_at_utc", "public_key", "kdf": {"name": "scrypt", "n": 131072, "r": 8, "p": 1, "salt"}, "aead": {"name": "AES-256-GCM", "nonce"}, "secret_key_sealed"}`,
  all bytes base64. The AES-GCM associated data is `b"AEGIS-OPERATOR-KEY-v1" + key_id.encode()`.

- [ ] **Step 1: Failing tests** (temp `AEGIS_HOME`, `_prompt` monkeypatched):
  - `test_keygen_seals_and_signs`: `keygen()`, then `sign(b"m")` verifies with `public_key()`. The file contains no
    raw secret key bytes, and its mode is 0600.
  - `test_wrong_passphrase_fails`: raises `OperatorKeyError` and produces no signature.
  - `test_refuses_without_tty`: the real `_prompt` with stdin monkeypatched to a non-TTY raises the exact message,
    and nothing is written.
  - `test_keygen_refuses_overwrite`.
  - `test_keygen_passphrase_mismatch_rejected`.
  - `test_tampered_record_fails`: flipping a byte in `secret_key_sealed` or `key_id` makes `sign` raise.
- [ ] **Step 2:** Run. Expected: FAIL.
- [ ] **Step 3: Implement** with `cryptography.hazmat.primitives.kdf.scrypt.Scrypt` and
  `cryptography.hazmat.primitives.ciphers.aead.AESGCM`. Add `operator` to `keygen_cmd` (it is not part of `all`,
  because it needs a person).
- [ ] **Step 4:** Run. Expected: PASS.
- [ ] **Step 5: Commit.**

### Task 3: Ledger

**Files:**
- Create: `aegis/fleet/ledger.py`
- Test: `tests/test_fleet_ledger.py`

**Interfaces:**
- Consumes:
  - Task 1: `Fleet`, `ledger_table_sha3`;
  - Task 2: `operator_key.sign`, `operator_key.public_key`;
  - `aegis.signing.load_keypair()` (writer key), `aegis.attest.canonical_json`, `aegis.keystore.fp`.
- Produces:
  - `OPERATOR_KINDS` and `WRITER_KINDS`, as frozensets of the Global Constraints sets.
  - `DOMAIN = b"AEGIS-FLEET-LEDGER-v1\n"`.
  - `class LedgerError(RuntimeError)`.
  - Entry dict: `{seq: int, at_utc: str, actor: str, kind: str, data: dict, prev_sha3: str, signer_fp: str, public_key_b64: str, entry_sha3: str, signature_b64: str}`.
    - `entry_sha3` is the SHA3-256 hex of `canonical_json` of the entry without `entry_sha3` and `signature_b64`.
    - The signature covers `DOMAIN + entry_sha3.encode()`.
    - `actor` is `f"{getpass.getuser()}/{'cli' or 'mcp'}"`.
  - `class Ledger`:
    - `Ledger(fleet_dir: str, fleet: Fleet)`;
    - `entries() -> list[dict]`;
    - `verify() -> None`, which raises `LedgerError`;
    - `append(kind: str, data: dict, actor: str) -> dict`. It picks the operator key for `OPERATOR_KINDS` and the
      writer key otherwise, signs, writes atomically under `fcntl.flock`, and verifies first.
  - `init_genesis(fleet_dir, fleet, actor) -> dict`: the first entry, kind `genesis`, with
    `data={"fleet": name, "ledger_sha3": ledger_table_sha3(fleet)}`. It refuses if the ledger exists.
  - `trust_update(ledger, new_fleet, actor)`: an operator entry with the new `ledger_sha3`. The signer must be in
    the **current** operators.
- `verify()` rules, each with its own `LedgerError` message:
  - `seq` is contiguous;
  - `prev_sha3` links each entry to the previous one;
  - each `entry_sha3` recomputes;
  - each signature verifies with its `public_key_b64`;
  - `keystore.fp(public_key) == signer_fp`;
  - `signer_fp` is in `operators` for an operator kind, or in `writers` for a writer kind (using the trust sets in
    force at that entry: genesis, then trust updates);
  - the current manifest's `ledger_table_sha3` equals the latest genesis or trust-update `ledger_sha3`;
  - the first entry is `genesis`.

- [ ] **Step 1: Failing tests** (temp `AEGIS_HOME`; writer key from `signing.keygen()`; operator key with a fake
  prompt):
  - `test_genesis_and_append_verify`
  - `test_edit_delete_reorder_detected`, parametrized over editing `data`, deleting an entry and swapping two
    entries
  - `test_operator_kind_signed_by_writer_rejected`: forge a `mode_confirmed` entry signed with the writer key
    through a raw write
  - `test_writer_kind_signed_by_untrusted_key_rejected`
  - `test_ledger_table_edit_detected`: add a fingerprint to the manifest's `operators` and the next `verify()`
    raises
  - `test_trust_update_requires_current_operator`
  - `test_append_verifies_first`: a corrupted ledger makes `append` raise and write nothing
  - `test_concurrent_append_serialised`: two processes append 20 entries each, and the chain stays valid with
    40 + 1 entries
- [ ] **Step 2:** Run. Expected: FAIL.
- [ ] **Step 3: Implement.** For atomic writes, write a temp file in the same directory, then `os.replace`.
- [ ] **Step 4:** Run. Expected: PASS.
- [ ] **Step 5: Commit.**

### Task 4: State and planner (pure)

**Files:**
- Create: `aegis/fleet/state.py`, `aegis/fleet/planner.py`
- Test: `tests/test_fleet_planner.py`

**Interfaces:**
- Consumes: Task 1 `Fleet`, `Service`, `Trust`; Task 3 ledger entries (dicts).
- Produces, in `state.py`:
  - `MODES = ("classical", "accept-both", "sign-hybrid", "hybrid-only")` and `rank(mode) -> int`.
  - `@dataclass FleetState`:
    - `modes: dict[str, tuple[str, float]]`: service → (mode, confirmed-at epoch), from `mode_confirmed`;
    - `manual: set[str]`;
    - `code_pr: dict[str, str]`: service → `"open" | "merged" | "closed"`;
    - `holds: dict[str, str]`;
    - `keys: dict[str, dict[str, str]]`: signer → {ed25519 hex: ml-dsa hex};
    - `peer_keys_confirmed: dict[str, str]`: verifier → sha3;
    - `edges: set[tuple[str, str]]`: confirmed (verifier, signer);
    - `rejected: set`;
    - `suggested_open: set[tuple[str, str]]`;
    - `overrides: dict[str, str]`;
    - `out_of_order: list[dict]`.
  - `state_from_ledger(entries: list[dict], fleet: Fleet) -> FleetState`. Edges are the manifest trust edges plus
    confirmed ones minus rejected ones, plus an implicit `(s, s)` for every signer with `self_verifies`.
- Produces, in `planner.py`:
  - `@dataclass(frozen=True) Action`: `service: str`, `kind: str` (`"code" | "mode" | "peer_keys" | "violation"`),
    `target_mode: str | None`, `blocked_by: tuple[str, ...]`; and property `allowed: bool`.
  - `peer_keys_sha3(fleet, state, verifier) -> str`: the SHA3-256 of `canonical_json` of the peer-key map that
    `keys.peer_keys(...)` (Task 5) would produce. The function lives here so the planner stays pure, and Task 5
    calls it.
  - `plan(fleet: Fleet, state: FleetState, now: float) -> list[Action]`: all candidate actions (allowed and blocked)
    in deterministic order (violations first, then by mode stage, verifiers before signers within a stage, then by
    service id).
- **Rules** (spec §3, with the self-verify, out-of-order, HOLD and per-service rules from the decisions):
  - `code`: an eligible Python service with no `code_pr` → allowed, unless it is held (`held: <reason>`).
    Non-Python services never get `code`; they are manual.
  - `mode accept-both`: `code_pr == "merged"`, or a manual service.
  - `mode sign-hybrid` for signer S: blocked by each of:
    - `S below accept-both`
    - `key not collected`
    - `verifier <V> below accept-both`
    - `verifier <V> peer keys not confirmed`
    - `verifier <V> peer keys stale` (confirmed sha3 differs from `peer_keys_sha3` now)
    - `verifier <V> held`
    - `open suggested edge <V>`
    - `external verifiers unknown` (unless overridden)
    - for a dual-role S, its own `peer keys not confirmed` / `peer keys stale`
  - `mode hybrid-only` for verifier V: blocked by `V below accept-both`, `signer <S> not at sign-hybrid`, and
    `signature lifetime of <S> not elapsed` (now < S's sign-hybrid confirmation + `max_signature_lifetime_s`).
    A signer with `self_verifies = false` and no verifier role needs only to be at `sign-hybrid`.
  - `peer_keys` action for a verifier: allowed when any trusted signer has a collected key and the confirmed sha3
    differs from the current one.
  - `violation`: one per `out_of_order` entry, with `blocked_by=(rule text,)`. Any action depending on that service
    gets `violation at <service>` in its `blocked_by`.

- [ ] **Step 1: Failing tests.** One table-driven test, `test_plan_table`, with one case per rule and per Review
  Focus item 1 and 4, each asserting the exact `Action` list (kind, target, `blocked_by` strings). Plus:
  - `test_held_verifier_blocks_its_signers_only`
  - `test_self_verifying_signer_waits_lifetime`
  - `test_out_of_order_confirmation_becomes_violation`
  - `test_order_deterministic` (shuffle the inputs; the output is identical)
  - `test_go_service_is_manual`
- [ ] **Step 2:** Run. Expected: FAIL.
- [ ] **Step 3: Implement** with no I/O, no clock calls (`now` is passed in) and no randomness.
- [ ] **Step 4:** Run. Expected: PASS.
- [ ] **Step 5: Commit.**

### Task 5: Keys and peer-key files

**Files:**
- Create: `aegis/fleet/keys.py`
- Test: `tests/test_fleet_keys.py`

**Interfaces:**
- Consumes: Task 3 `Ledger.append`; Task 4 `peer_keys_sha3`, `FleetState`.
- Produces:
  - `add_key(ledger, fleet, signer: str, ml_dsa_pk: bytes, ed25519_hex: str | None, actor) -> dict`. It validates
    `len == 1952` and checks that the signer exists with the role. `ed25519_hex` is required if the signer has more
    than one Ed25519 key and must be one of them. It appends a `key_collected` entry with
    `{signer, ed25519, ml_dsa}` (hex).
  - `peer_keys(fleet, state, verifier) -> dict[str, str]`: {ed25519 hex: ml-dsa hex} for every signer the verifier
    trusts that has a collected key. Later keys replace earlier ones per Ed25519 key.
  - `write_peer_keys(path, mapping) -> str`: writes JSON (sorted keys, LF) and returns its SHA3-256.

- [ ] **Step 1: Failing tests:**
  - `test_add_key_validates_length_and_signer`
  - `test_multi_key_signer_needs_ed25519`
  - `test_peer_keys_map_and_hash_matches_planner`: `write_peer_keys`'s hash equals `peer_keys_sha3`
  - `test_rotation_changes_hash`
  - `test_file_readable_by_helper`: the written file works with `aegis/data/aegis_pqc_rollout.peer_pqc_key` under
    `AEGIS_PQC_PEER_KEYS`
- [ ] **Step 2:** Run. Expected: FAIL.
- [ ] **Steps 3–4: Implement, then run.** Expected: PASS.
- [ ] **Step 5: Commit.**

### Task 6: Discover (suggested edges)

**Files:**
- Create: `aegis/fleet/discover.py`
- Test: `tests/test_fleet_discover.py`

**Interfaces:**
- Consumes: Task 1 `Fleet`; Task 3 `Ledger`; Task 4 `state_from_ledger`.
- Produces: `suggest(fleet, checkouts: dict[str, str], state) -> list[dict]`, where `checkouts` maps service →
  local path. It returns `{verifier, signer, evidence: [{"kind", "file", "line"}]}` for edges that are not
  declared, confirmed or rejected. Evidence kinds:
  - `ed25519_key_literal`: the signer's key as hex, base64 or PEM inside a verifier's tracked text files;
  - `jwt_iss_kid`: an `iss`/`kid` string literal assigned in the signer's repository equals one compared in the
    verifier's;
  - `peer_keys_file`: a JSON file in the verifier that maps the signer's Ed25519 key.

  Also `record(ledger, suggestions, actor)`, which appends `edge_suggested` entries.
- Scan only files git tracks (`git ls-files`), skip anything over 1 MB, and skip binary files.

- [ ] **Step 1: Failing tests** with tmp git repositories:
  - `test_key_literal_suggests_edge` (hex, base64 and PEM variants)
  - `test_jwt_iss_suggests_edge`
  - `test_declared_or_rejected_not_resuggested`
  - `test_evidence_has_file_and_line`
  - `test_untracked_and_large_files_ignored`
- [ ] **Step 2:** Run. Expected: FAIL.
- [ ] **Steps 3–4: Implement, then run.** Expected: PASS.
- [ ] **Step 5: Commit.**

### Task 7: Forge client and config editors

**Files:**
- Create: `aegis/fleet/forge.py`, `aegis/fleet/config_edit.py`
- Test: `tests/test_fleet_forge.py`, `tests/test_fleet_config_edit.py`

**Interfaces:**
- Produces, in `forge.py`:
  - `class ForgeClient(Protocol)`:
    - `find_pr(repo: str, branch: str) -> dict | None` (`{"url", "state"}`);
    - `push_branch(checkout: str, branch: str, message: str) -> None`, which commits every change in the checkout
      and force-pushes the branch;
    - `create_pr(repo: str, branch: str, base: str, title: str, body: str) -> str` (URL);
    - `pr_state(url: str) -> str` (`"open" | "merged" | "closed"`).
  - `GhCliForge`: uses `git` and `gh pr list --head <branch> --json url,state`, `gh pr create`, and
    `gh pr view --json state`, run with `subprocess` and argument lists (no shell).
  - `FakeForge(root: str)`: stores pull requests in `root/prs.json`, pushes to local bare repositories, and offers
    `merge(url)` for tests.
- Produces, in `config_edit.py`: `set_key(path: str, dotted_key: str, value: str) -> bool`, which returns `False`
  when the file can't be edited safely. It supports:
  - `.env`: a `KEY=value` line;
  - `.json`: dotted path, keeping 2-space indentation;
  - `.toml`: a single `key = "value"` line, found by a regex under its table;
  - `.yaml`/`.yml`: a line-based edit of an existing scalar at a dotted path, matched by indentation.

  Anything else, or an ambiguous match, returns `False` and leaves the file untouched.

- [ ] **Step 1: Failing tests.**
  - FakeForge: `test_find_create_state_merge_roundtrip`.
  - GhCliForge: `test_gh_calls_are_argument_lists` (monkeypatch `subprocess.run`; assert the argv and that
    `shell=False`).
  - config_edit: a test per format (round trip preserving other lines), `test_ambiguous_yaml_returns_false`,
    `test_missing_key_returns_false`.
- [ ] **Step 2:** Run. Expected: FAIL.
- [ ] **Steps 3–4: Implement, then run.** Expected: PASS.
- [ ] **Step 5: Commit.**

### Task 8: Executor (`fleet next`, refresh, confirm, override, edge decisions)

**Files:**
- Create: `aegis/fleet/executor.py`
- Test: `tests/test_fleet_executor.py`

**Interfaces:**
- Consumes: Tasks 1–7. Also `aegis.remediate.orchestrator.Orchestrator` (`rollout="staged"`), `Budgets`,
  `aegis.sandbox.SandboxRunner`, and the port factory `aegis.cli._make_port`, refactored into
  `aegis/inference/factory.py` `make_port(args)` if it is needed outside the CLI (keep `cli._make_port` as an alias).
- Produces:
  - `refresh(ledger, fleet, forge) -> list[dict]`: for each `pr_opened` entry with no terminal entry, query
    `pr_state` and append `pr_merged` or `pr_closed`.
  - `next_actions(fleet, ledger, now) -> list[Action]`: refreshes nothing and is pure-ish (state from the ledger,
    then `planner.plan`).
  - `execute(fleet, ledger, forge, actions, *, port_args, workdir, dry_run: bool, max_repos: int, actor) -> list[dict]`,
    returning one result per action:
    - **dry run**: lists the repositories and the estimated model calls (code actions × the pipeline's per-item call
      budget), with no writes, no ledger entries and no model calls;
    - **code action**: clone or fetch the repository into `workdir/<service>`, then run the Orchestrator on
      `<checkout>/<path>`. On any SHIP, copy the shipped tree into the checkout, `push_branch` to
      `aegis/<service>/pqc-staged`, then `find_pr` or `create_pr` (body = the concatenated item PR summaries) and
      append `pr_opened`. On HOLD (verifier: any item; signer-only: all items), append `hold` with the reasons.
      Model calls are capped at `max_repos` code actions per run.
    - **mode action** with `mode_config`: `config_edit.set_key`, then branch `aegis/<service>/pqc-mode-<mode>` and a
      pull request. Without `mode_config`, or when `set_key` returns `False`, the result is `{"checklist": ...}` and
      nothing is pushed.
    - **peer_keys action** with `peer_keys_config`: write the file with `keys.write_peer_keys`, then branch
      `aegis/<service>/pqc-peer-keys` and a pull request. Otherwise write it to `workdir/peer-keys/<service>.json`.
    - **Idempotence**: always `find_pr` before `create_pr`; a found pull request is recorded rather than duplicated.
  - `confirm(ledger, fleet, service, mode, *, manual: bool, peer_keys_sha3: str | None, now, actor)`: appends
    `mode_confirmed` (operator). It sets `out_of_order: true` when the confirmation breaks a rule (the planner would
    not have allowed `mode`, or it is a downgrade).
  - `override(ledger, signer, reason, actor)`, `edge_accept(...)`, `edge_reject(...)`: operator entries.

- [ ] **Step 1: Failing tests** with FakeForge, local git repositories, and an answer-book port built from the
  staged_services reference (`tests/_qualify_helpers.reference_script`):
  - `test_dry_run_writes_nothing`: the ledger and forge are unchanged, and the result lists repositories and the
    call estimate.
  - `test_code_action_opens_pr_and_records`.
  - `test_idempotent_after_crash`: push succeeds, `pr_opened` not recorded, rerun → one pull request, recorded.
  - `test_hold_recorded_and_nothing_pushed`.
  - `test_mode_config_pr_and_checklist_fallback`.
  - `test_peer_keys_pr_written_and_hash_recorded`.
  - `test_max_repos_cap`.
  - `test_confirm_out_of_order_flagged`.
  - `test_refresh_records_merge`.
- [ ] **Step 2:** Run. Expected: FAIL.
- [ ] **Steps 3–4: Implement, then run.** Expected: PASS.
- [ ] **Step 5: Commit.**

### Task 9: CLI `aegis fleet …` and the dashboard section

**Files:**
- Create: `aegis/fleet/cli.py` with `main(argv) -> int`.
- Modify: the `aegis/cli.py` `COMMANDS` table: add `"fleet": "aegis.fleet.cli:main"`, kept alphabetical.
- Modify: `aegis/dashboard.py`: an optional fleet section when `build_dashboard` gets `fleet_status`.
- Test: `tests/test_fleet_cli.py`

**Interfaces:**
- Subcommands, exactly as in spec §10: `init`, `discover`, `edge accept|reject`, `key add`, `peer-keys`, `plan`,
  `next`, `confirm`, `override`, `status`, `verify`, `trust update`.
  - Common flags: `--manifest` (default `aegis-fleet.toml`) and `--fleet-dir` (default `.aegis-fleet/`).
  - `--json` on `plan` and `status`.
  - `next` takes `--execute` plus the provider options (reuse `_provider_args`).
- Every subcommand except `init` and `verify` loads the manifest and runs `Ledger.verify()` first. On failure it
  exits 3 with the error.
- Operator-only subcommands (`init`, `edge`, `key add`, `confirm`, `override`, `trust update`) end up in
  `operator_key.sign` (the prompt).

- [ ] **Step 1: Failing tests** (temp dirs, fake prompt):
  - `test_fleet_in_commands_table`: the table stays sorted and resolves.
  - `test_plan_json_shape`.
  - `test_status_shows_violations_first`.
  - `test_ledger_failure_exits_3`.
  - `test_operator_command_without_tty_fails`: subprocess with stdin=DEVNULL, non-zero exit, nothing appended.
  - `test_dashboard_fleet_section_renders`.
- [ ] **Step 2:** Run. Expected: FAIL.
- [ ] **Steps 3–4: Implement, then run.** Expected: PASS.
- [ ] **Step 5: Commit.**

### Task 10: MCP tools

**Files:**
- Modify: `aegis/mcp_server.py`. Add tools `aegis_fleet_status`, `aegis_fleet_plan`, `aegis_fleet_discover` and
  `aegis_fleet_next`, plus server flags `--fleet-execute` (default off), `--manifest` and `--fleet-dir`.
- Modify: `docs/MCP.md` (one section).
- Test: `tests/test_mcp.py` (extend).

**Interfaces:**
- `aegis_fleet_next` is a dry run unless the server was started with `--fleet-execute`. No tool argument changes
  that. MCP-written entries use `actor=".../mcp"` and the writer key, so only writer kinds are possible.
- No tool for `confirm`, `edge`, `key`, `override` or `trust`.

- [ ] **Step 1: Failing tests:**
  - `test_fleet_tools_exist`
  - `test_no_operator_tools_in_schema`: no tool name or argument matches `confirm|edge|key|override|trust|operator`
  - `test_fleet_next_dry_run_without_server_flag`
  - `test_fleet_next_args_cannot_enable_execute`
  - `test_mcp_cannot_write_operator_kind`: calling `Ledger.append("mode_confirmed", ...)` from the server context
    without the operator prompt fails
- [ ] **Step 2:** Run. Expected: FAIL.
- [ ] **Steps 3–4: Implement, then run.** Expected: PASS.
- [ ] **Step 5: Commit.**

### Task 11: End-to-end fixture fleet

**Files:**
- Create: `tests/fixtures/fleet/`:
  - `make_fleet.py` builds, at test time, four local git repositories from `tests/fixtures/remediation/staged_services/before` (signer, verifier) plus a second Python verifier and a Go manual node;
  - `aegis-fleet.toml` template;
  - answer-book directories.
- Test: `tests/test_fleet_e2e.py`

- [ ] **Step 1: Failing test** `test_fleet_end_to_end` (FakeForge, fake prompt, temp `AEGIS_HOME`, fake clock):
  1. `init` → `discover` suggests the second verifier's edge. `sign-hybrid` is blocked by `open suggested edge`.
     Then `edge accept`.
  2. `next --execute` opens 3 code pull requests (not the Go node), and a second run opens none.
  3. FakeForge merges them. `confirm accept-both` for all four services (Go with `--manual`).
  4. `key add` for the signer → `peer-keys` pull requests → merge → `confirm --peer-keys <sha3>` per verifier.
  5. The planner allows the signer `sign-hybrid` → config pull request → merge → `confirm sign-hybrid`.
  6. Verifier `hybrid-only` is blocked until the clock passes `max_signature_lifetime`, then allowed.
  7. `verify --trust` passes, and editing any ledger byte fails it.
  - Also `test_out_of_order_confirm_blocks_dependants`.
- [ ] **Step 2:** Run. Expected: FAIL (wiring gaps).
- [ ] **Step 3: Fix wiring only** (no rule changes; any rule change goes back to Task 4's tests).
- [ ] **Step 4:** Run the e2e test and then the full suite (`| tail -3`). Expected: PASS.
- [ ] **Step 5: Commit.**

### Task 12: Docs and changelog

**Files:**
- Create: `docs/FLEET.md`, covering:
  - the manifest reference (spec §1 fields);
  - the operator key and its threat model ("an agent with a shell cannot fake deployment state without the
    passphrase");
  - the unlock rules table;
  - the ledger and verification;
  - a worked walkthrough mirroring Task 11;
  - limits.
- Modify: `README.md`, `docs/INFERENCE.md`, `docs/PILOT-RUNBOOK.md`. Wherever they say Aegis never pushes or opens
  a pull request, add the exception for `aegis fleet next --execute` and `--fleet-execute` only, using the
  operator's `gh` login. `docs/ROADMAP.md`: tick cross-service sequencing.
- Create: `changes/fleet-planner.added.md`.
- [ ] **Step 1:** Write the docs. Run `python tools/changelog.py check` (OK) and
  `grep -rn "never push\|never opens\|does not open" README.md docs/`. Every hit must carry the fleet exception.
- [ ] **Step 2: Commit.**
