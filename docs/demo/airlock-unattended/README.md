# Second unattended SHIP on a real repository: airlock, 2026-12-09

This folder reproduces [the agent-link run](../agent-link-unattended/) on a second, unrelated open-source repository.
An external coding agent drove Aegis from scan to attestation with no manual patching. The result was a signed
ML-DSA-65 SHIP bundle that passes the standalone verifier. The run record is signed too. Everything a third party needs
to check it is here.

## Verify in one minute

From a clean checkout, with Python 3.11+ and `git`. Aegis itself is not needed.

```sh
git clone https://github.com/exocognosis/aegis-pqc && cd aegis-pqc
python3 -m venv /tmp/aegis-verify && /tmp/aegis-verify/bin/pip install -q 'pqcrypto==1.0.0'
/tmp/aegis-verify/bin/python -I tools/aegis-verify.py bundle docs/demo/airlock-unattended/attestation-wi-7ddbab25.json \
  --trust 2215a5b9ac7d82f43668b2b25aba7f0d34bdb62072e16bf87225f6d622a0338b \
  --require-scope 08812d8e652db613909b29ba088d4300209b1e742138ab5b6e833ae909a1c4cd \
  --min-mutation-score 1.0 --max-equivalent 0 --min-mutants 9 \
  --base-commit 4663d54c --require-rollout staged
```

Success: the last line is `VERIFIED` and the exit code is 0. The JSON above it shows `"verdict": "SHIP"`, every check
`true`, and `"scope_override": false`. A different `--trust` fingerprint, or any change to a signed value (for example
the mutant `"killed"` count), prints `FAILED` with exit code 1.

What `VERIFIED` proves: the pinned key's ML-DSA-65 signature covers the whole canonical bundle; the signed inventory and
plan hashes match and the RFC 6962 Merkle root recomputes; and the signed claims meet your pins: scope hash, mutation
gate 9/9 killed with none equivalent, base commit `4663d54c`, `staged` rollout. It checks signed records; it does not
re-run the tests or fetch the target repository. The fingerprint is published in this repository, so it shows
which key signed, not who holds it. It does not tie the bundle to source code: `retree.py` does that, and the signed run record is checked separately (see [Verification notes](#verification-notes)).

| | |
|---|---|
| Target | https://github.com/sneg55/airlock @ `4663d54cbfa1fdd66305313e198e76b8de974d92` (MIT) |
| Work item | `wi-7ddbab25`: ED25519 -> HYBRID-ED25519-MLDSA65, approval-signature verification in `src/executor/verify.py`, staged rollout |
| Verdict | **SHIP** on attempt 1 of 4, bundle format 1.3 |
| Gate states | CONTEXT_BUILT, PATCH_PROPOSED, PATCH_APPLIED, TESTS_PASS, PATCHED, MUTANTS_GENERATED, TESTS_PROPOSED, DIFF_TESTS_PASS, MUTANTS_KILLED, ATTESTED |
| Mutation gate | 9/9 killed, 0 equivalent (operators: accept-all 3, skip-length-check 1, strip-pqc-verify 1, pin-mode 4) |
| Baseline | airlock's own suite, 106 tests, all passing before the change; 156 after (50 new) |
| Gate wall time | 42 s (airlock's suite runs in about 2 s) |
| Agent | `claude-opus-5-5`, a Claude Code subagent with a fresh context: 194,686 tokens, 60 tool calls, 15.9 min (`agent-usage.json`) |
| Model qualification | Not qualified in this configuration. The same model scored 6/15 single-shot on qualification scope v2 (2026-12-12, indicative, [run](../../../bench/qualification/2026-12-12-opus-5.5-in-app-v2/README.md)); its misses are a gate false positive (finding F) and a model API error (finding G). That run measures single-shot answers, not this agent-driven setup |
| Aegis | `a927b3b06e86a551b22b888c5bbcdc9a32585096` (PR #68, signed run records; merged to `main`). Aegis itself made no model calls (provider `mcp-agent`) |
| Signer (ML-DSA-65) | `2215a5b9ac7d82f43668b2b25aba7f0d34bdb62072e16bf87225f6d622a0338b` |
| Sandbox image | `sha256:77cf1862f353056ab76ca751c194b06350fc1a022b3a470e8b741941815a5678`: Aegis's sandbox Dockerfile on a pinned Python 3.13 base (`sandbox-python3.13.Dockerfile`), network-isolated |
| Base tree_sha3 | `878a22e0785bcbeb0e3da11c44d49267f4c35a0c5c27fa98db0af27811ff66dc` (a clean checkout) |
| Head tree_sha3 | `58431afb3387c408d83d1d50b3ade6ff423908f66d2832a4adf1338c8967d3b9` (clean checkout + rollout helper + diff + new tests) |
| Merkle root | `2e7db2d008997f019438a27310ed05a5d3f123706e0e172dee86571ba72c6984` |

## Verification notes

- **The mutant floor is 9 here, not 10.** The agent-link demo used `--min-mutants 10`, and this bundle fails that one
  relying-party check with `"policy_min_mutants": false` (every signature, hash and gate check still passes). Aegis
  derives mutants from the patch's own added lines, and this patch is smaller. A verifier who wants at least 10 should
  reject it; the gate itself requires every mutant killed, and it was.
- The scope pin comes from Aegis's own default scope document, not from the bundle.
- **Signed run record.** `remediation-run.json` is signed under the run-record domain (`AEGIS-RUN-v1`). From an Aegis
  checkout at `a927b3b0` or later:
  `python -m aegis verify-run docs/demo/airlock-unattended/remediation-run.json --trust 2215a5b9…338b` prints `VALID`.
  The standalone verifier does not check run records yet.
- **Tie the bundle to source.** `retree.py` clones airlock at the base commit and builds the head tree. It adds Aegis's
  rollout helper as `src/executor/aegis_pqc_rollout.py`, applies the agent's diff from `submission.json`, and writes
  its test file. It prints both `tree_sha3` values, which match the signed `subject.base` and `subject.head`:
  `python docs/demo/airlock-unattended/retree.py /tmp/retree` (from an Aegis checkout at `a927b3b0` with Aegis installed).

## The first attempt held, and why that was the right answer

airlock declares `requires-python = ">=3.13"`, and Aegis's default sandbox runs Python 3.12. The first, model-free check
(`aegis remediate --answers <empty dir>`, so no model is called) held both eligible items:

- At Aegis `a927b3b0`: `HOLD - dependency resolution failed: ERROR: THESE PACKAGES DO NOT MATCH THE HASHES…`. The
  lock has no Python 3.12 wheels for its compiled dependencies (pydantic-core, jiter, rpds-py, cffi). pip fell back to
  source archives, which the lock's wheel hashes do not cover. The HOLD was correct, but its reason was misleading.
- With the fix in [#75](https://github.com/exocognosis/aegis-pqc/pull/75) (Aegis now compares `requires-python` with the sandbox interpreter before pip
  runs): `HOLD - dependency manifest not resolvable: the project requires Python >=3.13 and the sandbox has Python
  3.12.16; use a sandbox image whose Python matches (AEGIS_SANDBOX_IMAGE)`. Kind `dependencies`, action `stop`.
  The signed run record and escalation from that check are in `hold-on-python-3.12/`.

The operator then built the same sandbox on Python 3.13 (`aegis sandbox build --python 3.13`, from #75; the
Dockerfile is `sandbox-python3.13.Dockerfile`, identical to the default except the digest-pinned base). On it, the
lock resolved with its hashes and all 106 baseline tests passed. Only then was the agent started.

## Reproduce the run

The harness is in `harness/`. It is the agent-link harness with the target as a parameter. Running it needs Docker,
Python 3.11+, git, and an agent that can run shell commands.

1. `sh harness/setup.sh a927b3b06e86a551b22b888c5bbcdc9a32585096 <run-dir>`. It clones Aegis and the target (airlock
   at the commit above by default; pass `<target-url> <commit>` for another repository). It then makes a venv,
   generates a fresh signing key in `<run-dir>/home`, and builds the default sandbox image.
2. Build the Python 3.13 sandbox from an Aegis checkout that has `--python` (`aegis sandbox build --python 3.13`). Then
   set `AEGIS_SANDBOX_IMAGE=aegis-sandbox-python3.13:local` in `<run-dir>/env.sh`.
3. Give the agent `harness/agent-brief.md` with `{RUN}`, `{HARNESS}`, `{TARGET}`, `{AEGIS_REPO}` and `{OPERATOR_TMP}`
   filled in (`agent-brief.resolved.md` is the copy used here). It explores through `harness/tools.py`, which exposes
   read-only `scan`, `plan`, `context` and `explain_hold` (`tool-calls.jsonl` lists its 4 calls). It drafts and tests
   in its own copy, then writes `submission.json`.
4. `<run-dir>/venv/bin/python harness/submit.py <run-dir> <run-dir>/submission.json <agent-label>`. This passes the
   submission unchanged to `AegisTools.qualify_patch`, which is what the `aegis_qualify_patch` MCP tool serves.
   `submission.sha256` is the hash of the file as submitted.
5. `MIN_MUTANTS=9 sh harness/verify.sh <run-dir> <attestation>` runs the verifier command above against your own run.

A rerun produces a different signer key, timestamps, and most likely a different patch: agent output is not
deterministic. The gates and the verification steps stay the same.

**Human steps:** none between setup and SHIP. Operator steps before the agent started: the model-free baseline
checks above, and the Python 3.13 image build. The agent chose its work item itself. Both `src/checkpoint` and
`src/executor` were eligible, and it took the executor because the verifier moves first in a staged rollout.

**Agent read audit:** the agent reports it read only the run directory, the harness, the Aegis source in the run
directory and the sandbox image. One deviation: while looking for ruff it listed `~/.cache/uv` and ran an offline
`uvx ruff` lookup. It reports no access to the agent-link evidence or anything else under the operator's checkouts.

## What the patch does and does not cover

- `verify()` in `src/executor/verify.py` goes through the staged-rollout helper. At the default mode, `accept-both`,
  existing Ed25519 approvals verify unchanged and hybrid ones are accepted when the signer's ML-DSA-65 key is known.
  PQC protection starts only when the checkpoint signs hybrid, so the bundle records `protection_at_default: none`.
- Checkpoint signing (`src/checkpoint/`, work item `wi-8844c294`) still signs Ed25519 only. The agent said so in its
  PR summary: `sign-hybrid` and `hybrid-only` must not be turned on until that item is migrated too.
- `pqcrypto==1.0.0` is a new dependency (`new_dependencies`). The agent did not edit `pyproject.toml` or `uv.lock`; a
  maintainer has to add it.
- `conftest.py` (`wi-ff5f53da`) is out of the pilot scope by pattern. Its escalation is in `escalations.jsonl`.

## Files

| File | What it is |
|---|---|
| `attestation-wi-7ddbab25.json` | The signed bundle record, byte-exact |
| `remediation-run.json` | Aegis's run record, signed (`AEGIS-RUN-v1`), byte-exact |
| `escalations.jsonl` | This run's escalation: the out-of-scope `conftest.py` item |
| `submission.json`, `submission.sha256` | The agent's submission (diff, test files, rationale, PR text) and its hash |
| `result-1.json` | What `qualify_patch` returned |
| `signer-fingerprint.txt`, `keygen.txt` | Bundle signer fingerprint; the anchor key fingerprints from setup |
| `aegis-commit.txt`, `sandbox-image-id.txt`, `sandbox-python3.13.Dockerfile`, `pip-freeze.txt`, `target-origin.txt` | Environment pins |
| `agent-usage.json`, `tool-calls.jsonl`, `*-utc.txt` | Agent cost, its Aegis tool calls, timestamps |
| `agent-brief.resolved.md`, `harness/` | The brief the agent got, and the harness scripts |
| `hold-on-python-3.12/` | The signed HOLD run record and escalations from the model-free check on the default sandbox |
| `retree.py` | Rebuilds both signed trees from public inputs |

**Left out on purpose:** the run's `home/` directory, which holds the private signing key, the agent's scratch copy of
the repository and its dependency cache.

**Edited:** `agent-brief.resolved.md` and `keygen.txt` had the operator's local paths replaced with `{RUN}`,
`{HARNESS}`, `{AEGIS_REPO}` and `{OPERATOR_TMP}`. Neither file is signed. The signed bundle and run records are unedited.

Code excerpts from airlock in `submission.json` and `remediation-run.json` are under airlock's MIT licence:
Copyright (c) 2026 Nick Sawinyh.
