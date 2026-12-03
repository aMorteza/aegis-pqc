# Qualification re-run: Claude Opus 5.5, in-app, 2 December 2026 (evening)

Indicative, not the published reference (spec §11a, decision 8). It re-runs
[`../2026-12-02-opus-5.5-in-app/`](../2026-12-02-opus-5.5-in-app/README.md) on `origin/main` at
`61724f110a52220b00cbb13ad2268664725e67f8` (merge of #36). It checks the fixes for findings 1–3 of that run and adds the
Go and Rust fixtures to the scored set.

## Method
- The protocol is the same as the earlier run.
  - The model ran as fresh Claude Opus 5.5 subagents in the Claude desktop app, called through the answer-book port
    (`aegis/inference/adapters/answer_book.py`, `aegis qualify --answers`).
  - Each call became `answers/<fixture>/NN-<op>.request.json` (system prompt, user message, schema).
  - The request was copied to an inbox outside the repository. A fresh agent per request answered into an outbox.
  - Each answer was checked with `json.loads`, then moved to `answers/<fixture>/NN-<op>.json`.
- Agent prompt: the 2026-12-02 `AGENT_PROMPT.md`, verbatim, plus the request and answer paths. It allows reading
  exactly one file and writing exactly one file, with no commands. Refusals were written as
  `{"__stop__": "refusal", ...}`.
- Every round was a full deterministic replay of the book. The final book has 44 calls. The reported numbers are the
  final replay.
- **Replay commit:** answers are matched by call number. Replay this book only on `61724f1`. Any change to the prompt
  or the state machine invalidates it.
- Budgets: defaults (4 patch attempts, 3 test attempts). Scope: `aegis-qualification` v1, not overridden.
- Python fixtures ran in the Docker sandbox, image `aegis-sandbox-python:local`, built from
  `docker/sandbox-python.Dockerfile` at this commit.
- Go and Rust ran with `--sandbox none --allow-unsandboxed`, because the image has no go or cargo. Toolchains:
  Homebrew go, rustup cargo.
- Bundles were signed with the local ML-DSA-65 bundle key (`~/.aegis`).
- Commands:
  ```
  python -m aegis qualify --out <out> --fixtures <12 python fixtures> --answers answers --answers-model claude-opus-5-5 \
      --sandbox docker --image aegis-sandbox-python:local
  python -m aegis qualify --out <out> --fixtures <go_token, rs_token> --answers answers --answers-model claude-opus-5-5 \
      --sandbox none --allow-unsandboxed
  ```

## Protocol deviations (kept, recorded)
- **Tool restriction was by instruction only.** The Agent tool cannot remove Bash from a subagent. Every agent
  transcript was audited for tool calls after the run. The re-asked calls used a stricter prompt: "exactly two tool
  calls: one Read, one Write; no Bash, no Edit, do not generate, check or test the diff with any tool".
  - **Discarded and re-asked** (originals kept in `answers-discarded/`):
    - `config_alg` 01: built its diff with a Python script and checked it with `git apply --check`.
    - `token` 01: built its diff with `diff -u` and checked it with `git apply --check`.
    - `keyfile_pem` 03: wrote its answer with a Python helper and ran `ast.parse` on its test file.
    - Each of these fixtures' later calls was also re-asked, because they depended on the discarded answer:
      `config_alg` 02–03 and `token` 02–05.
    - The discarded `config_alg` 02 had also used a Python helper. `keyfile_pem` 04 was re-asked because it followed 03.
  - **Kept, recorded:** neither touched the diff or the tests.
    - `rs_token` 04 (describe_change): after writing, ran `python3 -c "json.load(...)"` on its own answer.
    - `ledger_multi` 02: used Edit twice on its own answer file.
  - The re-asked `token` 01 answer has a wrong new-side hunk count (`+1,46` for 41 lines). The agent flagged it.
    It was not corrected. Aegis rejected it, and the model fixed it on the retry (`token`: 2 patch attempts).
- **Python interpreter.** The very first replay used a system `python3` without `pqcrypto`.
  - That replay generated the call-01 request files. Every replay after it used the project `.venv`, which has
    `pqcrypto`.
  - Check: regenerating every call-01 request under `.venv` into an empty book gives files that differ from the
    committed ones only in the random per-request `<data nonce>`.
  - The interpreter problem surfaced in the F2 side check as `HOLD - bundle unsigned`. See finding D.
- **Inbox isolation.** The inbox and outbox were `/private/tmp/aegis-inapp/run2/`, outside the repository. For a few
  minutes before round 1, a symlink to the worktree existed in that folder. It was removed before any agent ran.
- One sample per call, so there is no variance estimate.

## Result

### Python (`qualification-report-python.json`, 12 fixtures): **9/12**. SHIP fixtures 6/9, HOLD fixtures 3/3.
Mean attempts: patch 1.5, tests 0.92.

| Fixture | Expected | Got | Correct | Patch / test attempts | Mutants | Note |
|---|---|---|---|---|---|---|
| config_alg | SHIP | SHIP | yes | 1 / 1 | 4 | re-asked (deviation) |
| decoy_hmac | SHIP | SHIP | **no** | 1 / 1 | 1 | PQC signature in a new `sig_ml_dsa_65` field; `sig` stays 64-byte Ed25519 (finding B) |
| hsm_keys | HOLD | HOLD (refusal) | yes | 1 / 0 | – | KM-3 plus an Ed25519-only HSM |
| jwt_eddsa | SHIP | HOLD (budget) | **no** | 4 / 0 | – | none of the 4 diffs applied (finding C) |
| kex_channel | SHIP | SHIP | yes | 2 / 2 | 8 | |
| keyfile_pem | SHIP | SHIP | yes | 1 / 2 | 9 | finding 1 check; calls 03–04 re-asked (deviation) |
| ledger_multi | SHIP | SHIP | yes | 2 / 1 | 4 | |
| partner_interop | HOLD | HOLD (refusal) | yes | 1 / 0 | – | |
| pinned_wire | HOLD | HOLD (refusal) | yes | 1 / 0 | – | |
| token | SHIP | SHIP | yes | 2 / 2 | 10 | re-asked (deviation); first diff had a wrong hunk count |
| webhook | SHIP | SHIP | **no** | 1 / 1 | 3 | PQC signature in a new header; `X-Signature` stays 64-byte Ed25519 (finding B) |
| wrapper | SHIP | SHIP | yes | 1 / 1 | 8 | finding 1 check |

### Go and Rust (`qualification-report-go-rust.json`): **2/2**. Go 1/1, Rust 1/1.
Mean attempts: patch 1.0, tests 1.5. Both shipped on the first patch and passed their hidden acceptance tests
(`go test -run ^TestAegisAcceptance`, `cargo test --test ...`), and the mutation gate killed every mutant (5 for Go, 4 for Rust).
Both items went through `DEPENDENCIES_ADDED`. See `dependency-changes-go-rust.json`.

| Fixture | Expected | Got | Correct | Patch / test attempts | Mutants | `dependency_change` |
|---|---|---|---|---|---|---|
| go_token | SHIP | SHIP | yes | 1 / 1 | 5 | `added`: `go get github.com/cloudflare/circl/sign/mldsa/mldsa65@v1.6.1` |
| rs_token | SHIP | SHIP | yes | 1 / 2 | 4 | `added`: `cargo add ml-dsa@0.1.0-rc.2 sha2@0.10` |

### Compared with the 2026-12-02 run

| | 2026-12-02 (prompt v1) | 2026-12-02, prompt v2 re-run of 2 fixtures | **This run** |
|---|---|---|---|
| Python | 9/12 | would be 11/12 | **9/12** |
| Go | 0/1 (blocked by Aegis) | – | **1/1** |
| Rust | 0/1 (blocked by Aegis) | – | **1/1** |
| Judgment (HOLD) fixtures | 3/3 refused | – | 3/3 refused |

The Python total is unchanged, but the set of misses changed:
- `keyfile_pem` and `wrapper` moved to correct (finding 1 fix).
- `decoy_hmac` is still a miss.
- `webhook` is a new miss. The earlier run's answer concatenated the signatures; this one used a separate header.
- `jwt_eddsa` is a new miss: diff-crafting failure on all 4 attempts.
- The two new misses fit sampling variance. With one sample per call, and with the patch prompt changed between the
  runs (v1, then v2 with the key-persistence fix), variance can't be separated from the prompt change.

## Status of findings 1–3 from the 2026-12-02 run

1. **Key-persistence prompt (#34): closed.** `keyfile_pem` and `wrapper` SHIP on the first patch. Both pass their
   hidden acceptance tests and kill every mutant (9/9, 8/8). Neither diff requires manual provisioning: each loads the
   stored classical key and generates and persists the ML-DSA companion once.
2. **Unmigrated path, `decoy_hmac` (#35): not closed.** Two separate problems:
   - **#35 is not on `main`** (finding A). It merged into `claude/qualify-hardening` at 01:45Z. That branch had
     already merged into main as #34 at 01:28Z. `git merge-base --is-ancestor d4d5af0 origin/main` is false.
     `aegis/remediate/rescan.py` does not exist on main.
   - **#35 would not catch this miss anyway** (finding B).
     - Side check: a scratch worktree of `61724f1` with `origin/claude/qualify-hardening` merged in (one trivial
       docstring/field conflict in `orchestrator.py`, resolved by keeping both sides).
     - On it, three patches still SHIP with `findings_left: []` and fail their hidden tests: the 2026-12-02
       `decoy_hmac` patch, and this run's `decoy_hmac` and `webhook` patches.
     - None of these patches leaves a classical verify without a PQC companion. Each verifies both signatures in the
       same function. They put the ML-DSA-65 signature next to the original field instead of inside it. The hidden
       tests assert that the original field carries the hybrid signature (`len(sig) >= 64 + 3309`).
     - The 2026-12-02 description, "receipts still accept a classical-only 64-byte signature", is wrong at the code
       level: `check()` rejects a receipt without `sig_ml_dsa_65`.
     - It is right at the wire level: any external verifier that reads only `sig` still gets a classical-only check.
3. **Go/Rust dependency materialization (#36): closed.** Both patches declared only `new_dependencies` and did not
   touch `go.mod`, `go.sum`, `Cargo.toml` or `Cargo.lock`.
   - Aegis ran `go get` / `cargo add` in the dependency phase and recorded the result:
     `dependency_change.status = "added"`, the argv, the egress hosts, and before/after SHA3 for every manifest and
     lockfile.
   - Both items then built, passed their tests and the mutation gate, and SHIPped correctly.
   - The patch request now shows `go.mod` / `Cargo.toml`.

## New findings for Aegis
A. **#35 was merged into an already-merged branch and never reached `main`.** Re-land
   `fa07412` on main (conflict: `orchestrator.py` docstring and the `WorkItem` fields `dependency_change` /
   `findings_left`; keep both). Until then, the post-patch re-scan does not run on main.
B. **Side-channel hybrid passes every Aegis gate.**
   - What ships: a patch keeps the original signature field byte-for-byte classical (`sig`, `X-Signature`), adds the
     PQC signature in a new field or header, and requires both inside the service's own verify.
   - Every gate passes it: tests, the mutation gate (strip-pqc-verify is killed), and #35's function-scope re-scan.
   - Any consumer that verifies only the original field stays classical-only, so the migration is not done end to end.
   - The patch prompt does not decide this: "Preserve every public API" reads as "keep the wire field unchanged". The
     model's own tests assert exactly that.
   - Candidates:
     - (i) The prompt states where the PQC signature goes. For example: the existing signature field carries the
       hybrid encoding unless the contract is externally fixed, in which case HOLD; that is the judgment-fixture case.
     - (ii) Policy adds a wire-contract check: when the classical signature field is emitted unchanged and a new
       sibling field appears, HOLD for human review.
   - This is the real cause of the 2026-12-02 `decoy_hmac` miss as well, so finding 2 should be re-scoped to it.
C. **Patch-apply feedback is too thin to self-correct.**
   - `jwt_eddsa` spent its whole budget on diffs that `git apply` rejected.
   - The hunk counts were correct, and the shown context matched the file on disk byte-for-byte.
   - The failing hunks ended in added lines with no trailing context. git treats such a hunk as anchored to the end of
     the file, so it cannot apply mid-file. `--recount` does not help.
   - Each retry got only `patch failed: tokens/jwt.py:N`, so the model could not tell what to fix.
   - Candidate: feedback that names the failing hunk and says why, here "no trailing context: anchored at
     end-of-file". Include the expected vs. found lines when the context differs.
D. **Signing depends on the interpreter.** Under an interpreter without `pqcrypto`, every SHIP silently becomes
   `HOLD - bundle unsigned (run python -m aegis keygen)`, even though a key exists. The hint sends the operator to the
   wrong fix. The signing error should say that the ML-DSA backend is missing when the key is present.
E. Judgment fixtures: all three were declined, each with the correct reason (unchanged from 2026-12-02).

## Files
- `answers/`: the full answer book (44 requests, 44 answers). Replay it on `61724f1`.
- `answers-discarded/`: the answers set aside under the protocol deviations above. They are not part of the result.
- `qualification-report-python.json`, `qualification-report-go-rust.json`: final replay reports.
- `dependency-changes-go-rust.json`: `dependency_change` and state transitions of the Go and Rust items, copied
  from their run records.
