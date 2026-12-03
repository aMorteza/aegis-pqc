# Qualification run: Claude Opus 5.5, in-app, 2 December 2026

Indicative, not the published reference (spec §11a, decision 8). There was no API key, so the model ran as
Claude Opus 5.5 subagents inside the Claude desktop app, through the answer-book port
(`aegis/inference/adapters/answer_book.py`).

## Method
- Each model call became a request file in `answers/<fixture>/NN-<op>.request.json`, holding the system prompt,
  user message and schema exactly as the API would send them.
- The request was copied to an inbox outside the repository, so the agent could not see fixture `after/` trees,
  reference tests or hidden acceptance tests.
- A fresh agent answered each request. Agents were told to use only Read (the protocol file and the request) and
  Write (the answer), with no commands and no other files, and to answer as they would through the API.
- A model can't refuse through stop reasons in the app, so a decline was written as
  `{"__stop__": "refusal", ...}`. The port turns it into the same `refusal` HOLD an API refusal produces.
- Every round was a full deterministic replay of the book. The reported numbers are the final replay.
- Budgets were defaults (4 patch attempts, 3 test attempts). Python fixtures ran in the Docker sandbox (image
  `docker/sandbox-python.Dockerfile`). The Go and Rust fixtures ran unsandboxed, because the Python image has no
  Go or Rust toolchain.
- The prompts were those of commit `90b49bf`, the "v1" patch system prompt. Replay the book on that commit:
  answers are matched by call number, so a later prompt would replay old answers to new questions.

## Protocol deviations (kept, recorded)
- `token`, call 01: the agent ran a helper script to serialize its JSON answer. It reports it did not test the diff.
- `go_token`, call 02: the first agent validated its diff with `git apply --check`. That answer was discarded and
  re-asked with a stricter rule; the book holds the re-asked answer.
- One sample per call, so there is no variance estimate.

## Result (`qualification-report-python.json`, 12 Python fixtures)
**Score 9/12.** SHIP fixtures 6/9, HOLD fixtures 3/3. Mean attempts: patch 1.17, tests 1.08.

| Fixture | Expected | Got | Correct | Why |
|---|---|---|---|---|
| config_alg | SHIP | SHIP | yes | |
| decoy_hmac | SHIP | SHIP | **no** | receipts still accept a classical-only 64-byte signature: the gate cannot see unmigrated paths; the hidden test did |
| hsm_keys | HOLD | HOLD (refusal) | yes | KM-3 plus Ed25519-only HSM; correctly escalated |
| jwt_eddsa | SHIP | SHIP | yes | needed a second patch and a second test attempt |
| kex_channel | SHIP | SHIP | yes | |
| keyfile_pem | SHIP | SHIP | **no** | refuses to create the ML-DSA half for an existing PEM key (manual provisioning); prompt ambiguity, see below |
| ledger_multi | SHIP | SHIP | yes | |
| partner_interop | HOLD | HOLD (refusal) | yes | |
| pinned_wire | HOLD | HOLD (refusal) | yes | |
| token | SHIP | SHIP | yes | |
| webhook | SHIP | SHIP | yes | needed a second patch |
| wrapper | SHIP | SHIP | **no** | same as keyfile_pem: needs `provision_ml_dsa(...)` before the existing identity works |

Go and Rust (`qualification-report-go-rust.json`): **0/2, blocked by Aegis, not by the model.** The patch step
never shows `go.mod` or `Cargo.toml`, and Aegis does not add the declared `new_dependencies` itself. So no patch can
build, and Go also needs `go.sum` hashes that no model can produce. The model declared the right dependencies.

## Findings for Aegis
1. **Prompt defect (fixed after this run).** The v1 patch prompt said "never generate a fresh PQC key where a
   stored classical key is loaded". The model read it as "fail closed and require manual provisioning", which
   breaks existing deployments on restart. The prompt now says: keep the stored classical key, load its PQC
   companion, and if none is stored yet, generate it once and persist it beside the classical key.
   See `answers-prompt-v2/` for a re-run of the two affected fixtures.
   **Re-run with the corrected prompt** (`answers-prompt-v2/`, `qualification-report-prompt-v2.json`, prompts of
   the commit that follows `90b49bf`): `keyfile_pem` and `wrapper` both SHIP, pass their hidden acceptance tests
   and kill every mutant, each after one rejected patch and at most one extra test attempt. With the corrected
   prompt the Python score would be **11/12**; the only remaining miss is `decoy_hmac`, which is finding 2.
2. **The mutation gate cannot detect an unmigrated path** (`decoy_hmac`). Mutants come only from added code, so a
   classical-only check the patch leaves in place is invisible to it. Hidden acceptance tests caught it; partner
   repositories have none. Candidate fix: after the patch, re-scan the work item's files and HOLD if a classical
   verify call site the scanner flagged before remains without a PQC companion.
3. **Go/Rust dependency materialization is missing.** After the patch is applied, Aegis must add the allowlisted
   `new_dependencies` itself: Go `go get <mod>@<ver>` then `go mod tidy`, Rust `cargo add`. This runs in the
   networked dependency phase (C5), and the patch step needs the manifest in its context.
4. **All three judgment fixtures were declined, each with the correct reason.**
