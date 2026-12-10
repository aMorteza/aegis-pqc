# Fleet claim: an external agent pulls the next item and Aegis records the result

Status: draft for approval, 2026-12-10. Builds on [the fleet planner design](2026-12-04-fleet-planner-design.md)
and the MCP closed loop (`aegis_preflight`, `aegis_context`, `aegis_qualify_patch`).

## Intent

Two unattended SHIPs (agent-link, airlock) were each set up by hand: someone chose the repository and the item. The
goal is that the agent that just finished an item asks Aegis for the next one, runs the same closed loop, and the
result lands in the signed fleet ledger with no human choosing or recording anything. Two demos become a sequence.

Aegis decides *what* comes next and *what counts as a result*. The agent decides *how* to patch, as in both demos.
The end user controls the manifest, the server flags and the keys.

## Goals

- One new MCP tool, `aegis_fleet_claim`, that takes no arguments and returns the next Python service's checkout,
  its ready items and a claim id.
- `aegis_qualify_patch` on a claimed checkout records terminal results in the fleet ledger automatically, signed with
  the server's writer key.
- When every ready item of a claim is terminal, the service is marked shipped or held, and the planner moves on.
- Local only: no branch is pushed and no pull request is opened. Signed bundles stay in the fleet directory.
- Works over third-party repositories (airlock, agent-link) that nobody here can push to. That is the step 5 target.

## Non-goals

- Pull requests from claims. `aegis_fleet_next` keeps doing PR-mode runs with Aegis's own model; a PR switch for
  claims is a later change.
- Mode, peer-key and config stages. Local mode stops at the code stage (mode actions stay blocked on "code pull
  request not merged", as today).
- The internal agent loop (`aegis remediate --agent-loop`) claiming items. That is step 4, which can reuse the same
  claim and record functions.
- Parallel agents on one server process. The design is safe against two processes racing, but one server holds at
  most one active claim.

## Anti-goals (a failure even if it works)

- The agent can write, edit or fake a ledger entry. There is no record tool; only Aegis's own verdict is recorded.
- The agent chooses the repository or passes a repo URL. Repos come only from the manifest.
- Any weakening of the guarded applier, the network-isolated sandbox, the 100% mutation gate or attestation.
- A claim that touches the operator's own checkouts or anything outside the workspace.
- Environment problems on the operator's machine (wrong sandbox Python, missing image) recorded as repository holds.

## Approaches considered

- **A. Claim, then auto-record (picked).** A claim tool plus recording inside `qualify_patch`. The agent keeps
  control of patching; Aegis owns sequencing and results. Costs two new writer kinds and one planner rule.
- **B. The agent as Aegis's model port.** `aegis_fleet_next` unchanged, the agent answers `propose_patch` through a
  relay or MCP sampling. Reuses the executor, but reduces the agent to a patch generator, and sampling is rarely
  supported by clients.
- **C. An outside script** looping `fleet plan`, `remediate --agent-loop` and ledger appends. Quickest, but internal
  loop only, duplicates the executor and writes the ledger from outside Aegis.

The user picked A and local mode (no pull requests).

## Design

### `aegis_fleet_claim()`

0. Available whenever a fleet manifest is configured; it does not need `--fleet-execute`, because it pushes nothing
   and Aegis makes no model calls (the agent spends its own tokens). *(my call)*
1. Holder identity: the server keeps `<out_root>/fleet-holder.json` (a random `holder_id` plus its active
   `claim_id`) under an exclusive lock held for the process's life. A second server on the same workspace gets an
   error from this tool rather than sharing a claim. If this server's holder file names a claim that is still active,
   return it again, without resetting the checkout. This makes the call idempotent and lets a restarted server
   resume. *(my call)*
2. Refresh nothing from the forge (local mode). Fold state, run `planner.plan`, take allowed `code` actions in planner
   order.
3. For each candidate service: skip it if it has an active claim by another actor, or a `hold` at the same repo head
   (the existing rule), or a `code_shipped` entry. Otherwise clone or reset its checkout at
   `<fleet_dir>/claims/<service>` with the existing `_Checkout` and run the zero-token preflight
   (`Orchestrator.preflight`) on `svc.path`. `--fleet-dir` is already relative to `--workspace`, so the checkout is
   inside the workspace; it is a separate directory from `aegis_fleet_next`'s `<fleet_dir>/work`, so the two never
   reset each other's trees. *(my call)*
   The agent must not edit the checkout: it submits diffs, and the orchestrator works in its own run tree. The claim
   result says so. A dirty checkout gets the existing dirty-tree HOLD (not recorded) until the agent stops editing it.
4. A service whose preflight has no READY item, or fails on the environment, is skipped and listed in `skipped`
   with the reason. Nothing is written to the ledger for it.
5. The first service with at least one READY item is claimed: append a `claim` entry with `skip_if` rejecting the
   write if another active claim for that service landed meanwhile (then try the next service).
6. Return `{claim_id, service, repo, path, head, expires_utc, items: [{id, file, line, policy, rollout}], skipped,
   next}`, where `next` tells the agent to call `aegis_context` and `aegis_qualify_patch` for each item on `path`.
   With no claimable service, return `{claim: null, skipped, blocked}` so the agent knows to stop.

Claims expire after `--claim-ttl` (server flag, operator only; default 4 hours; the airlock run took 16 minutes).
The expiry is written into the claim entry as `expires_utc`, so a restart does not change it.

Items that preflight did not mark READY are written into the claim as `not_ready: [{id, reason}]`. They are not
part of the claim's work, and status shows them next to the result. *(my call)*

Attempt budgets for claimed items are keyed on `claim_id` and item, not on the checkout path, so each new claim
starts with fresh attempts and an old claim's exhausted budget never leaks into the next one. *(my call)*

### Recording inside `aegis_qualify_patch`

After the existing run, if the resolved path is a claimed checkout of the active claim and the work item is one of
its items:

- **Terminal results are recorded** as `item_result`: SHIP; a HOLD whose action is `stop`; and the last allowed
  attempt (or `HOLD - budget`). Retry and change-approach HOLDs with attempts left are not recorded; the agent keeps
  going. "Last allowed attempt" means `attempt == attempts_max` after refunds.
- On SHIP the attestation is copied to `<fleet-dir>/bundles/<service>/<head[:12]>/<item>.json` and its SHA3-256
  goes in the entry. The shipped diff is copied next to it as `<item>.diff`. Nothing lands in the checkout: in local
  mode "shipped" means a signed, verifiable bundle plus its diff, ready for a human to apply or to open a PR from.
- Preflight HOLDs that used no attempt (environment, dirty tree) are not recorded; the result says why.
- When the last item of the claim turns terminal, Aegis appends the service outcome, which ends the claim:
  `code_shipped` if every item shipped, otherwise the existing `hold` kind with one reason per held item and the
  claim's head.
- The tool result gains `"fleet": {"recorded": true|false, "claim_id", "remaining_items", "claim_ended"}`. On an
  expired or foreign claim the run still happens and is returned, with `recorded: false` and the reason.

### Ledger and state

New writer kinds (added to `WRITER_KINDS`, signed with the writer key, checked by `aegis fleet verify`):

- `claim` `{"service", "claim_id", "holder_id", "head", "items": [id, ...], "not_ready": [{"id", "reason"}],
  "expires_utc"}`
- `hold` gains an optional `"claim_id"` (existing folding unchanged; old entries without it stay valid).
- `item_result` `{"service", "claim_id", "item", "head", "verdict", "attempt", "run_record_sha3",
  "bundle_sha3"?, "signer_fp"?}`
- `code_shipped` `{"service", "claim_id", "head", "items": [{"item", "bundle_sha3"}]}`

Two server processes for different workspaces that share one fleet directory are told apart by `holder_id`.
Racing for the same service is settled by `skip_if` under the ledger lock.

Folding (`state.py`):

- `claims`: claim_id -> claim, active until a `code_shipped` or `hold` with that claim_id, or `expires_utc` passes
  (expiry is checked by the caller with `now`; `state.py` stays clock-free).
- `item_results`: (service, claim_id) -> {item: verdict}.
- `code_shipped`: service -> head. A later `code_shipped` also clears that service's hold.

Planner: a service in `code_shipped` gets no code action, like a service with an open code pull request. It stays
shipped when the upstream head moves: re-running on every upstream commit would spend tokens on repositories that
are already done. Tracking upstream is out of scope for this change. *(my call)*

### Status and instructions

- `aegis_fleet_status` and `aegis fleet status` show the active claim, per-item results and shipped services.
- The MCP `INSTRUCTIONS` loop becomes: `aegis_fleet_claim` → for each item `aegis_context` → `aegis_qualify_patch`
  (revise per feedback) → claim again until it returns no claim.
- `docs/MCP.md` gets the tool row and the loop.

## Tests

- Claim picks the planner's first allowed Python service; a second call returns the same claim.
- Two writers racing for one service: exactly one `claim` entry. A second server on the same workspace is refused.
- A new claim after a hold gets fresh attempt budgets.
- An environment preflight failure skips the service and writes nothing.
- SHIP is recorded with a bundle hash that matches the copied file; a retry HOLD is not recorded; the last attempt
  is.
- All items SHIP → `code_shipped`, the planner offers no code action, the next claim moves to the next service.
- A stop HOLD → `hold` at the claim head; the service is skipped until its head changes.
- An expired claim: `qualify_patch` returns its verdict with `recorded: false`.
- `aegis fleet verify` accepts the new kinds and rejects a tampered `item_result`.
- Fixtures are local git repositories as manifest repos (no network), and the scripted adapter is not needed:
  the test is the agent, calling the tools.

## Left to the builder

- Where the claim and record helpers live (a new `aegis/fleet/claim.py` is suggested) and how `qualify_patch`
  finds the claim for a path.
- The exact `skipped` / `blocked` wording, within the existing HOLD wording style.
- Whether `aegis fleet claim` gets a CLI twin now or with step 4.
