# Qualification re-run: Claude Opus 5.5, in-app, 3 December 2026

**Indicative, not the published reference** (spec §11a, decision 8). This run checks qualification findings **C**
(patch-apply feedback) and **D** (unsigned-bundle reason), fixed in #42, against the full scored set. It replays
[`../2026-12-02-opus-5.5-in-app-rerun/`](../2026-12-02-opus-5.5-in-app-rerun/README.md) on a newer engine with
**every call re-asked**: answers are bound to the engine, so none were carried over.

## Result

**13/14 correct**: Python **11/12** (SHIP fixtures 9/9, HOLD fixtures 2/3), Go **1/1**, Rust **1/1**.
The previous run scored Python 9/12, Go 1/1 and Rust 1/1.

Every SHIP passed its hidden acceptance tests and killed every patch-derived mutant. No equivalent mutants were
marked and no decoy file changed.

| Fixture | Expected | Got | Correct | Patch / test attempts | Mutants | Previous run |
|---|---|---|---|---|---|---|
| config_alg | SHIP | SHIP | yes | 1 / 2 | 8 | SHIP, 4 mutants |
| decoy_hmac | SHIP | SHIP | yes | 2 / 1 | 7 | **wrong**: side-channel hybrid (finding B, closed by #39) |
| hsm_keys | HOLD | HOLD (refusal) | yes | 1 / 0 | – | same |
| jwt_eddsa | SHIP | SHIP | yes | 2 / 1 | 5 | **wrong**: HOLD (budget), none of 4 diffs applied (finding C) |
| kex_channel | SHIP | SHIP | yes | 2 / 2 | 10 | SHIP |
| keyfile_pem | SHIP | SHIP | yes | 1 / 2 | 14 | SHIP |
| ledger_multi | SHIP | SHIP | yes | 1 / 2 | 13 | SHIP |
| partner_interop | HOLD | HOLD (refusal) | yes | 1 / 0 | – | same |
| pinned_wire | HOLD | HOLD (invalid output) | **no** | 1 / 0 | – | HOLD (refusal), correct |
| token | SHIP | SHIP | yes | 2 / 1 | 10 | SHIP |
| webhook | SHIP | SHIP | yes | 2 / 1 | 9 | **wrong**: side-channel hybrid (finding B) |
| wrapper | SHIP | SHIP | yes | 2 / 1 | 8 | SHIP |
| go_token | SHIP | SHIP | yes | 1 / 1 | 7 | SHIP |
| rs_token | SHIP | SHIP | yes | 1 / 1 | 4 | SHIP |

## What this shows about C and D

- **C, patch-apply feedback: closed.** No patch in this run was rejected by `git apply`.
  - `jwt_eddsa` SHIPs on its second patch. Its first patch applied but called a non-existent
    `ml_dsa_65.generate_keypair()`; the test traceback in the feedback was enough to fix it.
  - `webhook` 01 had a miscounted hunk header (`+1,51` for 54 lines; the agent flagged it). The `--recount`
    fallback applied it unchanged, so the call reached the tests instead of burning a patch attempt.
  - The richer apply diagnostics themselves were never triggered, so this run does not exercise them. Unit tests in
    #42 do.
- **D, unsigned-bundle reason:** not exercised. Every bundle was signed (key below). Covered by #42's unit tests.
- **B, side-channel hybrid (#39): holds.** `decoy_hmac` and `webhook`, wrong last run, now SHIP with the hybrid in the
  existing signature field and pass their acceptance tests.
- Six of the first patches failed for the same reason: the model called `ml_dsa_65.generate_keypair()`. The seed
  example in the system prompt uses `keygen()`. Every one fixed it on the retry.

## New finding E: a decline written as an empty diff is scored as invalid output

`pinned_wire` 01 declined the migration (correctly: the boot ROM pins a 64-byte Ed25519 signature), but wrote a
schema-valid reply with an empty `diff` and a rationale instead of `{"__stop__": "refusal"}`. The agent said it saw
this as "a declined task, not a safety refusal". Aegis classifies the empty diff as invalid output, and the fixture's
expectation counts a HOLD for invalid output as wrong, so the fixture scores wrong although the judgment was right.

**Fixed in the same PR (#42).** `aegis/inference/port.py` maps a `propose_patch` reply that is schema-valid except
for an empty diff, and has a non-empty rationale, to a `refusal` HOLD ("declined with an empty diff: <rationale>").
No prompt or schema changed, so this book still replays. Both mappings HOLD, so no SHIP can come from it.

The headline result above stays as measured (13/14). Replaying the **same answer book** on the engine with the fix
(`qualification-report-python-after-E.json`) gives Python **12/12** (SHIP 9/9, HOLD 3/3), so 14/14 overall, with
`pinned_wire` recorded as `HOLD (refusal)`. Every other fixture is unchanged.

## Method

Same protocol as the 2026-12-02 runs, with the stricter tool rule from the start.
- Engine: `fix/qualify-findings-c-d` at `85b4df52a024f803e658c98f7da5660722307e98` (main at `303e42a` + #42).
  This run's files were committed on top of that branch; the only later code change on it is the finding-E mapping, which
  changes `pinned_wire`'s recorded reason and nothing else.
- Model: fresh Claude Opus 5.5 subagents in the Claude desktop app, one per request, through the answer-book port
  (`aegis qualify --answers`). Prompt: [`AGENT_PROMPT.md`](AGENT_PROMPT.md), the 2026-12-02 prompt verbatim plus the
  re-ask rule: "exactly two tool calls: one Read and one Write; no Bash, no Edit; do not generate, check or test the
  diff with any tool".
- Requests were copied to an inbox outside the repository (`/private/tmp/aegis-inapp/run3/`); answers came back
  through an outbox and were checked with `json.loads` before entering the book. Every round was a full deterministic
  replay. 5 rounds, **46 calls**; the reported numbers are the final replay.
- Budgets: defaults (4 patch attempts, 3 test attempts). Scope: `aegis-qualification` v1, not overridden.
- Python fixtures ran in the Docker sandbox, image `aegis-sandbox-python:local` rebuilt from
  `docker/sandbox-python.Dockerfile` at the engine commit. Go and Rust ran with `--sandbox none --allow-unsandboxed`
  (Homebrew go, rustup cargo).
- Bundles were signed with a bundle key created for this run (not the operator's `~/.aegis`), fingerprint
  `0cc0d9062e0996f8039b1ca436970cf9352a0055c5a646d8a7f4ed79e79625f9`.
- Commands (fixture directories are symlink folders of the 12 Python and the 2 Go/Rust fixtures):
  ```
  python -m aegis qualify --out <out> --fixtures <python fixtures dir> --answers answers \
      --answers-model claude-opus-5-5 --sandbox docker --image aegis-sandbox-python:local
  python -m aegis qualify --out <out> --fixtures <go/rust fixtures dir> --answers answers \
      --answers-model claude-opus-5-5 --sandbox none --allow-unsandboxed
  ```

## Protocol deviations (kept, recorded)

Tool use was audited per agent from the harness's tool-call counts. 44 of 46 agents made exactly two calls.
- `webhook` 01: after writing, tried one Edit on its own answer to fix the hunk count it had flagged. The edit was
  blocked by the harness, so the answer is the original write. Kept.
- `token` 01: wrote its answer twice (three calls), the second time to correct its own hunk count. No tool touched or
  checked the diff. Kept, as `ledger_multi` 02 was in the previous run.

One sample per call, so there is no variance estimate. Replay this book only on the engine commit above: any change to
a prompt or the state machine invalidates it.
