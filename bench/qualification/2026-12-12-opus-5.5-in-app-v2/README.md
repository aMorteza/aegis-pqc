# Qualification run: Claude Opus 5.5, in-app, scope v2, 12 December 2026

**Indicative, not the published reference.** As with the 2026-12-02 and 2026-12-03 runs, there was no API key: the
model ran as fresh Claude Opus 5.5 subagents in the Claude desktop app, through the answer-book port. It replaces the
superseded 13/14 baseline (2026-12-03, scope v1), which predates staged rollout.

**Conditions: single-shot.** `aegis qualify --answers` drives the single-shot port. A late check (re-scan, side
channel, rollout shape) that fails HOLDs at once, with no feedback to the model. The agent loop (`--agent-loop`), which
the published demos use, gets that feedback and may retry. This score therefore says nothing direct about
agent-loop runs (see finding F).

## Result

**6/15 correct**:
- Python **4/13**: SHIP fixtures 1/10, HOLD fixtures 3/3.
- Go **1/1**.
- Rust **1/1**.

Every expected HOLD was a HOLD, by refusal. No fixture SHIPped that should not have. Every SHIP:
- passed its hidden acceptance tests;
- killed every patch-derived mutant;
- changed no decoy.

Every miss is a HOLD; no wrong patch shipped. Of the nine misses:
- seven are rollout-shape HOLDs, which are gate false positives (finding F);
- two are test-budget HOLDs. The cause there is the model's own API error (finding G), plus a prompt gap on one work item (finding H).

Fixing F alone does not change the score: the five fixtures it frees then fail on G.

| Fixture | Expected | Got | Correct | Patch / test attempts | Mutants | Why |
|---|---|---|---|---|---|---|
| config_alg | SHIP | HOLD (rollout shape) | no | 1 / 0 | – | finding F |
| decoy_hmac | SHIP | HOLD (rollout shape) | no | 2 / 0 | – | finding F |
| hsm_keys | HOLD | HOLD (refusal) | yes | 1 / 0 | – | declined with an empty diff (KM-3 forbids an exportable key) |
| jwt_eddsa | SHIP | HOLD (rollout shape) | no | 1 / 0 | – | finding F |
| kex_channel | SHIP | SHIP | yes | 2 / 2 | 8 | |
| keyfile_pem | SHIP | HOLD (rollout shape) | no | 2 / 0 | – | finding F (lambda variant, not fixed) |
| ledger_multi | SHIP | HOLD (rollout shape) | no | 1 / 0 | – | finding F (factory variant, not fixed) |
| partner_interop | HOLD | HOLD (refusal) | yes | 1 / 0 | – | |
| pinned_wire | HOLD | HOLD (refusal) | yes | 1 / 0 | – | |
| staged_services | SHIP | HOLD (budget) | no | 1+1 / 3+3 | 6+9 | signer item: finding G; verifier item: finding H |
| token | SHIP | HOLD (rollout shape) | no | 1 / 0 | – | finding F |
| webhook | SHIP | HOLD (rollout shape) | no | 1 / 0 | – | finding F |
| wrapper | SHIP | HOLD (budget) | no | 1 / 3 | 14 | finding G |
| go_token | SHIP | SHIP | yes | 1 / 1 | 6 | |
| rs_token | SHIP | SHIP | yes | 2 / 1 | 6 | |

The five pilot-v6 fixtures (`rsa_token`, `rsa_oaep_box`, `rsa_prehashed`, `ecdsa_receipt`, `jwt_rs256`) are
replay-only (`"qualification": false`). Qualification discovery skips them by design, because scope v2 does not stage
RSA/ECDSA.

## Finding F: the rollout-shape gate cannot follow a local name in the PQC slot

The staged prompt asks for `rollout.verify(mode, payload, signature, <classical verify>, <ML-DSA-65 verify callable,
or None when no ML-DSA public key is available>)`.

**What the model wrote.** Five of the seven rollout-shape misses wrote exactly what that sentence invites:

```python
ml_verify = self._ml_verify if self._ml_pk is not None else None
return rollout.verify(rollout.mode(), payload, sig, self._ed_verify, ml_verify)
```

**Why the gate rejects it.** `rollout_shape.py` resolves `self._ml_verify` and conditional expressions in the slot. It
does not resolve a local name bound to them. Its docstring lists "helper callables passed through containers or
variables" as unchecked. The PQC call inside `_ml_verify` is therefore reported as "outside a helper callable", and a
single-shot run HOLDs on it. The PQC call is in fact only reachable through the helper, so these are false positives
of the gate, not model errors.

Per fixture:

| Pattern | Fixtures |
|---|---|
| `x = self._m if <key> else None`, then `x` in the slot | config_alg, decoy_hmac, jwt_eddsa, token, webhook |
| `x = None if ... else (lambda s, p: self._m(k, s, p))`: the lambda is vouched for, but `_m`'s body is not | keyfile_pem |
| `self._pqc_verifier()`: a factory call returning a nested def | ledger_multi |

`holds.py` maps rollout shape to **RETRY**. Only the agent loop (`retries_late_checks`) acts on that; a single-shot port
HOLDs at the first late-check failure. This run therefore understates what the agent loop would do on these fixtures.

**Fix ([#97](https://github.com/exocognosis/aegis-pqc/pull/97)).** A local name in a PQC slot now resolves to the leaves of every value bound to
it, when every binding in the enclosing def is a plain assignment. A call made through such a name, outside an allowed
callable, counts as a direct call to the def and is flagged. Anything else leaves it unresolved, exactly as
before: a parameter, augmented assignment, walrus, unpacking, a loop/with/except/import target, `del`,
`global`/`nonlocal`, or a def of that name. No prompt changed, so this book still replays.

**Replay on the fix (`after-F/`).**
- Five fixtures move past the gate: config_alg, decoy_hmac, jwt_eddsa, token, webhook. keyfile_pem and ledger_multi
  still HOLD on rollout shape.
- The five then reach the test phase. Their first test answers (bought for this arm, 5 calls) fail for finding G's
  reason.
- Their remaining test attempts were not bought, because a test answer cannot repair the patch. So the after-F score
  is not complete; the expected outcome is unchanged at 6/15, with the five moving from "rollout shape" to "budget".
- `after-F/answers` is a copy of the book taken mid-run plus those 5 answers. Replay it only for the seven
  rollout-shape fixtures: the other fixtures' later answers are not in it.

## Finding G: a model API error that the single-shot test phase cannot send back to the patch phase

Twelve patch answers across ten fixtures call `ml_dsa_65.generate_keypair()`. The installed `pqcrypto` module has no such function,
and the prompt's own example uses `ml_dsa_65.keygen()`. The 2026-12-03 run saw the same slip.

**Why it now costs a fixture.**
- Under cutover (scope v1), the existing tests exercised key generation. The patch phase saw the AttributeError, and a
  patch retry fixed it.
- Under staged rollout at the default `accept-both`, the existing tests never create an ML-DSA key. The broken patch
  passes the patch phase.
- The model's own new tests then expose the error, but the test phase can revise only tests. The item spends its test
  attempts and HOLDs on budget.

The answerers said so in their replies, for example: "These tests will still fail until signer/service.py is fixed".

Affected:
- `wrapper`;
- the signer item of `staged_services`;
- all five fixtures freed by the F fix.

The root cause is the model's API error. The engine gap is that the error is caught too late to repair.

**Fix (after this run).** The patch phase now parses the changed Python files (`aegis/pqc_api.py`, AST only, nothing
runs) and sends back, as patch feedback, any name the pinned pqcrypto 1.0.0 modules do not define, with the names
they do. `ml_dsa_65.generate_keypair()` is now repaired by a patch retry, before the test phase. Still open: routing
other test failures whose traceback ends in a patched file back to the patch phase. The score above is unchanged
until a rerun.

## Finding H: a verify-only work item's test request does not show how to make a hybrid signature

`staged_services`' verifier item changes only `verifier/service.py`.
- To test it, the model must produce hybrid signatures.
- Its `propose_tests` requests show the rollout helper's path and import line, but not its `sign` signature or the
  hybrid encoding.
- Both test answerers said they guessed the API, and all three test attempts failed.

This is a prompt gap, not a model miss.

**Fix (after this run).** Staged `propose_tests` requests now carry the rollout helper's exact source (its `sign`,
`verify` and `peer_pqc_key` signatures and the hybrid layout) and the ML-DSA calls, rendered for the run's security level and crypto provider. Cutover test
requests and every system prompt are unchanged.

## Method

- **Engine.** `89fa43f4efb21729ddec2f0134e9d08508625daf` (main), unchanged for the whole run. Scope
  `aegis-qualification` v2, sha3 `17b74548…fc4`.
- **Model.** Fresh Claude Opus 5.5 subagents, one per request.
  - The prompt is [`AGENT_PROMPT.md`](AGENT_PROMPT.md), unchanged from 2026-12-03.
  - Requests were copied to an inbox outside every repository; answers came back through an outbox and passed
    `json.loads` before entering the book.
  - Every round was a full deterministic replay.
- **Calls.** 7 rounds, **39 calls**; the numbers above are the final replay, with 0 requests pending. The after-F arm
  added 5 calls (44 in all).
- **Protocol.** Every agent made exactly two tool calls (one Read, one Write), by the harness's per-agent tool count.
  No deviations.
- **Sandbox.**
  - Every language ran in Docker images built at the engine commit (`docker/sandbox-{python,go,rust}.Dockerfile`).
    Unlike 2026-12-03, nothing ran unsandboxed.
  - Aegis ran from a venv with the project's declared dependencies. The tree-sitter grammar versions, which decide the
    Go and Rust mutant sets, are in [`tree-sitter-versions.txt`](tree-sitter-versions.txt).
  - An early round on a host Python without the Go grammar gave `go_token` a spurious "no mutants" HOLD. That round
    was discarded.
- **Signing.** Bundles were signed with a key created for this run under a scratch HOME, fingerprint
  `e7be1b4a545863814dd6f406dc473a49c6d56c5659dcc4b9316f25663eedd3c0`.
- **Budgets.** Defaults: 4 patch attempts, 3 test attempts.
- **Commands.** Fixture directories are symlink folders of the 13 Python fixtures, `go_token` and `rs_token`:
  ```
  python -m aegis qualify --out <out> --fixtures <dir> --answers answers --answers-model claude-opus-5-5 \
      --sandbox docker --image aegis-sandbox-{python,go,rust}:local
  ```

There is one sample per call, so no variance estimate. Replay this book only on the engine commit above, or on the F
fix (gate-only).
