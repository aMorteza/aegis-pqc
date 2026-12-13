# Live X25519 → X25519 + ML-KEM-768 run on a real repository: HOLD, escalation, engine fix, SHIP (2026-12-11)

## Verify in one minute

From a clean checkout, with Python 3.11+ and `git`. Aegis itself is not needed.

```sh
git clone https://github.com/exocognosis/aegis-pqc && cd aegis-pqc
python3 -m venv /tmp/aegis-verify && /tmp/aegis-verify/bin/pip install -q 'pqcrypto==1.0.0'
/tmp/aegis-verify/bin/python -I tools/aegis-verify.py bundle docs/demo/foundation-protocol-x25519/attestation-wi-0a51666e.json \
  --trust 1a048a9651879927c749b6c488333ed176d69d78ad0ec601cbf14b87c553f3a6 \
  --require-scope 196b516d8c2414db1437502ec33136cc8252bf7f82d3006aa410b2a76e69678e \
  --min-mutation-score 1.0 --max-equivalent 0 --min-mutants 8 \
  --base-commit 2ea04c25 --require-rollout cutover
```

Success: the last line is `VERIFIED` and the exit code is 0. The JSON above it shows `"verdict": "SHIP"`, every check
`true`, and `"scope_override": false`. A different `--trust` fingerprint, or any change to a signed value (for example
the mutant `"killed"` count), prints `FAILED` with exit code 1.

What `VERIFIED` proves: the pinned key's ML-DSA-65 signature covers the whole canonical bundle; the signed inventory and
plan hashes match and the RFC 6962 Merkle root recomputes; and the signed claims meet your pins: scope hash, mutation
gate 8/8 killed with none equivalent, base commit `2ea04c25`, `cutover` rollout. It checks signed records; it does not
re-run the tests or fetch the target repository. The fingerprint is published in this repository, so it shows
which key signed, not who holds it. It does not cover the two signed run records in `runs/` (HOLD, then SHIP): see [Verification notes](#verification-notes).

**Target:** [FoundationAgents/foundation-protocol](https://github.com/FoundationAgents/foundation-protocol) @ `2ea04c25`, work item `wi-0a51666e`
(`X25519 -> HYBRID-X25519-MLKEM768`, `fp/core/cryptor.py`: an X25519 + HKDF-SHA256 + AES-GCM encryptor).
**Scope:** `aegis-pilot@5` (`196b516d…678e`), the first pilot scope with key agreement. **Agent:** Claude Opus 5.5 (`claude-opus-5-5`), unattended,
submitting through the Aegis MCP methods under the HOLD policy. 177,230 tokens, 34 tool calls, about 10 minutes.

## What happened

1. **Attempt 1: HOLD.** The patch applied and the 89 existing tests passed. The post-patch re-scan then held the item on
   `Ed25519SignerVerifier.sign` (`fp/core/cryptor.py:55`). That site is a signature in the same file and belongs to
   another work item, `wi-e305e9d5`, which this run did not request. No X25519 patch can clear it. Aegis's escalation
   said `retry`, but the agent saw that retrying could not help. It stopped, wrote `escalation-note.md` quoting the
   escalation, and named three decisions for a human (`decisions.md`). 3 of 4 attempts were left.
2. **Operator decision:** the engine was wrong (`operator-decision.md`). The fix is aegis-pqc commit `7c1e3d2`: the
   signature re-scan now judges signature work items only. It comes with a regression test, and signature items are
   unchanged.
3. **Attempt 2: SHIP.** The engine checkout moved to `7c1e3d2` and the operator resubmitted the agent's submission
   unchanged (`submission-1.sha256` matches both submissions). No model was called. All 8 patch-derived mutants were
   killed, and the gate took 26 s. The bundle is signed.

The patch feeds both shared secrets into one SHA3-256 combiner, which also binds the ephemeral and recipient X25519
keys, then HKDF, then AES-GCM. It rejects X25519-only keys, ML-KEM-only keys and old payloads. The PR summary says it
breaks the wire format and the key format, and that `pqcrypto` still has to be added to `pyproject.toml`/`uv.lock`.
The patch adds 28 new tests in one file.

## Verification notes

The Rust verifier
([exocognosis/aegis-attest](https://github.com/exocognosis/aegis-attest), formats 1.3/1.4) gives the same verdict.
`aegis verify-run <record> --trust <fingerprint>` reports both signed run records in `runs/` as VALID: `-01` with the HOLD, `-02` with the SHIP.

## What this run does not show

- The engine changed between attempts: 92fd25b, then 7c1e3d2. Both commits are recorded (`aegis-commit*.txt`).
- The ML-KEM key travels in a new PEM block next to the X25519 one. Deployed peers need the new key format, so this is a cutover.
- The wire-contract check ran and was clean. The signature re-scan does not cover key agreement.

## Reproduce

Run `sh harness/setup.sh 92fd25b <run-dir> https://github.com/FoundationAgents/foundation-protocol 2ea04c25363a495fde13166779c90b6a7c3c3780 foundation-protocol`,
then give an agent `harness/agent-brief.md` with `{WORK_ITEM}` set to `wi-0a51666e`. `agent-brief.resolved.md` is the
brief as given, with local paths redacted. Not published: the signing key (`home/`), the agent's scratch copy and its
dependency cache.
