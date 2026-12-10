# Fleet Claim Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** An external MCP agent calls `aegis_fleet_claim` to get the next fleet service, runs the existing closed loop,
and Aegis records each terminal result in the signed fleet ledger (local mode, no pushes).

**Architecture:** Three new writer kinds (`claim`, `item_result`, `code_shipped`) folded by `state.py`; a planner rule
treating `code_shipped` like an open code PR; a new `aegis/fleet/claim.py` holding the holder lock, claim selection
and result recording; MCP wiring in `aegis/mcp_server.py` (new tool, recording inside `qualify_patch`, claim-keyed
budgets, `--claim-ttl`).

**Tech Stack:** Python 3.11+, pytest, FastMCP client (existing `call`/`list_tools` helpers in `tests/test_mcp.py`).

**Spec:** `docs/superpowers/specs/2026-12-10-fleet-claim-design.md`

## Global Constraints

- Never weaken the guarded applier, bypass the network-isolated sandbox, let the agent modify existing test
  assertions or CI files, or skip the 100% mutation gate.
- No tool lets the agent write a ledger entry; the claim tool takes no arguments (`test_no_operator_tools_in_schema`
  must keep passing with `aegis_fleet_claim` in `FLEET_TOOLS`).
- Claims never push, never open PRs, never call Aegis's model port, and do not require `--fleet-execute`.
- Repos come only from the manifest. Claim checkouts live at `<fleet_dir>/claims/<service>`; bundles at
  `<fleet_dir>/bundles/<service>/<head[:12]>/<item>.json` and `<item>.diff`.
- `--claim-ttl` default 14400 seconds; expiry is stored in the claim as `expires_utc`.
- `state.py` stays pure (no I/O, no clock); expiry is decided by callers passing `now`.
- Old ledgers (no new kinds, `hold` without `claim_id`) stay valid.
- Tests use a temp `AEGIS_HOME` (existing fixtures), never `~/.aegis`, and no network.
- Run tests with the dev venv: `/private/tmp/claude-501/-Users-rickglenn-Developer-aegis-pqc/46c1c309-c7d3-4457-9f64-b38b547c0f65/scratchpad/devvenv/bin/python -m pytest`.

## Review Focus

- A claim that expires mid-run: the late `qualify_patch` must still return its verdict, with `recorded: false`.
- A second MCP server on the same workspace: claim refused, not shared.
- A retry/change HOLD with attempts left must not end the claim; the last attempt must.
- A dirty claim checkout (agent edited files): dirty-tree HOLD returned, nothing recorded, claim still active.
- A re-claim after a hold must start with fresh attempt budgets, not inherit `HOLD - budget`.

---

### Task 1: Ledger kinds, state folding, planner rule

**Files:**
- Modify: `aegis/fleet/ledger.py:53` (`WRITER_KINDS`)
- Modify: `aegis/fleet/state.py` (docstring shapes, `FleetState`, `state_from_ledger`, new `active_claims`)
- Modify: `aegis/fleet/planner.py:220` (code action rule)
- Test: `tests/test_fleet_claim_state.py`

**Interfaces:**
- Produces: `WRITER_KINDS` includes `"claim"`, `"item_result"`, `"code_shipped"`.
- Produces: `FleetState.claims: dict[claim_id, dict]` (claim data plus `"ended": bool`),
  `FleetState.item_results: dict[(service, claim_id), dict[item, verdict]]`, `FleetState.code_shipped: dict[service, head]`.
- Produces: `state.active_claims(st: FleetState, now: float) -> dict[claim_id, dict]` (not ended, `expires_utc` > now).
- Entry shapes exactly as the spec's "Ledger and state" section; `hold` may carry optional `claim_id`.

- [ ] **Step 1: Write failing tests** in `tests/test_fleet_claim_state.py`, building entries as plain dicts with
  `seq`, `kind`, `data`, `at_utc` and calling `state_from_ledger(entries, fleet)` (fleet from
  `tests/_fleet_helpers.ledger_fleet` with one Python service `sig`):
  - `test_claim_active_until_code_shipped`: a `claim` (claim_id `c1`) → `active_claims(st, now)` has `c1`; after a
    `code_shipped` with claim_id `c1` → empty, and `st.code_shipped == {"sig": head}`.
  - `test_claim_ended_by_hold_with_claim_id`: `claim` then `hold` with `claim_id: "c1"` → `c1` ended,
    `st.holds["sig"]["head"] == head`.
  - `test_claim_expires`: `active_claims(st, now=expiry_epoch + 1) == {}`.
  - `test_item_results_folded`: two `item_result` entries → `st.item_results[("sig","c1")] == {"wi-a": "SHIP", "wi-b": "HOLD - refusal"}`.
  - `test_code_shipped_clears_hold`: `hold` then later `code_shipped` → `"sig" not in st.holds`.
  - `test_planner_no_code_action_when_shipped`: `planner.plan(fleet, st, now)` has no `code` action for `sig`
    after `code_shipped`; has one before.
  - `test_ledger_accepts_new_writer_kinds`: append `claim`, `item_result`, `code_shipped` through
    `Ledger.append(kind, data, actor)` with the writer key (use the setup in `tests/test_fleet_ledger.py`), then
    `led.verify()` passes; flipping one byte of an `item_result` `data` value in the file makes `verify()` raise
    `LedgerError`.
- [ ] **Step 2: Run** `pytest tests/test_fleet_claim_state.py -q` → FAIL (unknown kind / missing attributes).
- [ ] **Step 3: Implement.** Add the kinds to `WRITER_KINDS`; document the shapes in the `state.py` docstring;
  add the three `FleetState` fields; fold in `seq` order (`claim` sets `claims[id] = {**data, "ended": False}`;
  `code_shipped` and `hold` with `claim_id` set `ended`; `code_shipped` sets `code_shipped[service]` and drops
  `holds[service]`); `active_claims` parses `expires_utc` with `state.epoch`, as for
  `at_utc`. Planner line 220: also require `sid not in state.code_shipped`.
- [ ] **Step 4: Run** the new file plus `tests/test_fleet_planner.py tests/test_fleet_ledger.py tests/test_fleet_executor.py -q` → PASS.
- [ ] **Step 5: Commit** `feat(fleet): claim, item_result and code_shipped ledger kinds`.

### Task 2: `aegis/fleet/claim.py`

**Files:**
- Create: `aegis/fleet/claim.py`
- Test: `tests/test_fleet_claim.py`

**Interfaces:**
- Consumes: Task 1's kinds, `state_from_ledger`, `active_claims`, `planner.plan`, `executor._Checkout`,
  `Ledger.append(kind, data, actor, skip_if=...)`, `holds.hold_action`.
- Produces:
  - `class ClaimError(RuntimeError)`
  - `class Holder: __init__(self, out_root: str)`; `.acquire() -> str` (creates or reads
    `<out_root>/fleet-holder.json` `{"holder_id", "claim_id"}`, takes an exclusive non-blocking `fcntl.flock` on
    `<out_root>/fleet-holder.lock` kept open for the object's life; raises `ClaimError("another Aegis MCP server
    holds fleet claims for this workspace")` if taken); `.holder_id: str`; `.claim_id: str | None`;
    `.set_claim(claim_id: str | None) -> None` (atomic rewrite).
  - `claim_next(fleet, led, *, holder: Holder, fleet_dir: str, now: float, ttl_s: int, preflight, actor: str) -> dict`
    where `preflight(src_dir: str, out_dir: str) -> dict` returns an `Orchestrator.preflight` report. Returns the
    spec's claim result (`claim_id, service, repo, path, head, expires_utc, items, not_ready, skipped, next`) or
    `{"claim": None, "skipped": [...], "blocked": [...]}`.
  - `find_claim(st, path: str, fleet_dir: str, now: float) -> dict | None`: the active claim whose checkout
    (`<fleet_dir>/claims/<service>/<svc.path>`, realpath) equals realpath(`path`).
  - `is_terminal(result: dict) -> bool`: SHIP; `result["escalation"]["action"] == "stop"`; verdict
    `"HOLD - budget"`; or `result["attempt"] == result["attempts_max"]`. False when `result["attempt"] is None`.
  - `record(led, fleet, claim: dict, result: dict, *, fleet_dir: str, workspace_root: str, actor: str) -> dict`:
    appends `item_result` (and on SHIP copies the attestation and the run's diff to the bundle paths, putting
    `bundle_sha3` = SHA3-256 hex of the copied attestation); when every claim item has a result, appends
    `code_shipped` (all SHIP) or `hold` with `claim_id`, `head` = claim head, one reason per held item
    (`"<item>: <verdict>"`). Returns `{"recorded": True, "claim_id", "remaining_items": [...], "claim_ended": bool}`.

- [ ] **Step 1: Write failing tests** in `tests/test_fleet_claim.py`. Fixture: a temp git repo initialised from
  `tests/fixtures/remediation/token/before` (`FIX` from `tests/test_remediate.py`, as `tests/test_mcp.py` uses it), a manifest with that repo as
  a Python service `tok` and a second Python service `tok2` (copy of the same repo), a ledger via `fc.main(["init", ...])`
  as in `tests/test_mcp.py::fleet_ws`. `preflight` is a stub returning READY items, except where noted.
  - `test_claim_next_picks_first_service_and_writes_claim`: result has `service == "tok"`, `path` exists under
    `<fleet_dir>/claims/tok`, one `claim` entry with `holder_id` and `expires_utc` = now + ttl.
  - `test_claim_next_idempotent`: second call with the same `Holder` returns the same `claim_id`; still one entry.
  - `test_second_holder_refused`: a second `Holder(out_root).acquire()` raises `ClaimError`.
  - `test_race_writes_one_claim`: two different holders (different out_roots, same ledger); the first claims
    `tok`, the second gets `tok2` (its `skip_if` sees the active claim).
  - `test_env_preflight_skips_without_entry`: stub returns no READY item with a sandbox reason → `claim: None`
    when both services fail, both listed in `skipped`, no new ledger entries.
  - `test_not_ready_items_listed`: stub returns one READY and one HOLD item → `items` has one, `not_ready` has
    `{"id", "reason"}`.
  - `test_is_terminal_table`: SHIP → True; retry HOLD with attempt 1 of 4 → False; stop HOLD → True;
    `HOLD - budget` → True; attempt 4 of 4 → True; `attempt is None` → False.
  - `test_record_ship_copies_bundle_and_ends_claim`: a fake SHIP result pointing at a temp attestation and diff →
    files at the bundle paths, `bundle_sha3` matches the copied file, `code_shipped` written, `claim_ended` True.
  - `test_record_mixed_writes_hold`: two items, one SHIP and one stop HOLD → `hold` with `claim_id` and reason
    `"wi-b: HOLD - refusal"`; next `claim_next` skips `tok` (hold at same head) and claims `tok2`.
- [ ] **Step 2: Run** `pytest tests/test_fleet_claim.py -q` → FAIL (module missing).
- [ ] **Step 3: Implement `aegis/fleet/claim.py`** with the signatures above. `claim_id` = `"cl-" + secrets.token_hex(6)`.
  `skip_if` predicate: any entry folding to an active claim for the same service. Candidate order = allowed
  `code` actions from `planner.plan` in returned order; skip services with an active claim, a hold at the checkout
  head, or a `code_shipped`.
- [ ] **Step 4: Run** `pytest tests/test_fleet_claim.py tests/test_fleet_claim_state.py -q` → PASS.
- [ ] **Step 5: Commit** `feat(fleet): claim selection, holder lock and result recording`.

### Task 3: MCP wiring, status, docs

**Files:**
- Modify: `aegis/mcp_server.py` (`Budget.claim_key`, `AegisTools.__init__` `claim_ttl`, `fleet_claim`,
  `qualify_patch` recording, `fleet_status`, `INSTRUCTIONS`, `aegis_fleet_claim` tool, `--claim-ttl` flag)
- Modify: `aegis/fleet/report.py` (status lines for active claim, item results, shipped services)
- Modify: `tests/test_mcp.py` (`FLEET_TOOLS`, new tests)
- Modify: `docs/MCP.md`; Create: `changes/fleet-claim.added.md`

**Interfaces:**
- Consumes: Task 2's `Holder`, `claim_next`, `find_claim`, `is_terminal`, `record`.
- Produces: tool `aegis_fleet_claim() -> dict`; `qualify_patch` result gains `"fleet": {...}` only when the path is
  a claim checkout; `Budget.claim_key(claim_id: str, work_item: str) -> str`; `AegisTools(..., claim_ttl: int = 14400)`.

- [ ] **Step 1: Write failing tests** in `tests/test_mcp.py`, extending `fleet_ws` into a `claim_ws` fixture whose
  manifest has one Python service backed by a git repo of `FIX/token/before` (sandbox `none`,
  `allow_unsandboxed=True` as `_ft` does):
  - `test_fleet_claim_tool_exists_without_args`: `"aegis_fleet_claim"` in tool names; added to `FLEET_TOOLS`.
  - `test_claim_then_reference_ship_is_recorded`: `aegis_fleet_claim` → for each item call `aegis_qualify_patch`
    with `_reference(wi)` adapted to the claim `path` → verdict SHIP, `res["fleet"]["recorded"] is True`; after the
    last item `claim_ended` True; the ledger has `item_result` and `code_shipped`; a second `aegis_fleet_claim`
    returns `claim: None`.
  - `test_retry_hold_not_recorded`: a submission that fails the mutation gate with attempts left →
    `res["fleet"]["recorded"] is False`, claim still active.
  - `test_claim_budget_fresh_per_claim`: exhaust attempts under claim A (record → hold), change the repo head,
    claim again → first `qualify_patch` reports `attempt == 1`.
  - `test_expired_claim_not_recorded`: `AegisTools(..., claim_ttl=0)` → verdict returned, `fleet.recorded` False
    with reason mentioning "expired".
  - `test_qualify_outside_claim_unchanged`: the existing `ws` fixture path → no `"fleet"` key.
  - `test_dirty_claim_checkout_not_recorded`: write a stray file into the claim `path` → dirty-tree HOLD,
    `attempt is None`, `fleet.recorded` False, claim still active in `aegis_fleet_status`.
  - `test_fleet_status_shows_claim`: after a claim, `aegis_fleet_status` includes `"claim"` with `claim_id` and items.
- [ ] **Step 2: Run** `pytest tests/test_mcp.py -q` → new tests FAIL.
- [ ] **Step 3: Implement.** `fleet_claim` goes through `self._fleet(...)` and builds `preflight` as
  `Orchestrator(None, self._runner(), Budgets(), allow_unsandboxed=self.allow_unsandboxed, rollout=self.rollout).preflight`.
  The `Holder` is created lazily once per `AegisTools` and `acquire()`d on first claim; `ClaimError` returns
  `{"error": ..., "error_kind": "claim"}`. In `qualify_patch`, before budgeting, fold the ledger (only if the
  manifest exists) and `find_claim`; if found and the item is in the claim, use `Budget.claim_key` for
  used/consume/refund; after building `res`, if `is_terminal(res)` and the claim is still active, call `record`
  and set `res["fleet"]`; otherwise set `res["fleet"] = {"recorded": False, "reason": ...}` (expired, not
  terminal, or item not in claim). Clear `holder.set_claim(None)` when `claim_ended`. Add `--claim-ttl` to
  `main()` and pass it through. Add the loop to `INSTRUCTIONS`; status shows the active claim, per-item results
  and `code_shipped`.
- [ ] **Step 4: Run** the full suite `pytest -q -x` → PASS (1641+ tests, plus the new ones).
- [ ] **Step 5: Docs.** `docs/MCP.md`: tool row and the claim loop; `changes/fleet-claim.added.md`: one paragraph.
- [ ] **Step 6: Commit** `feat(mcp): aegis_fleet_claim and automatic ledger recording`.
