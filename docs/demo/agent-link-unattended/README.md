# Unattended SHIP on a real repository: agent-link, 2026-12-06

An external coding agent took a real open-source repository with no manual patching. It drove Aegis through scan, plan,
patch and tests, differential tests, the mutation gate and attestation. The result was a signed ML-DSA-65 SHIP bundle
that passes the standalone verifier. This folder holds everything a third party needs to check it.

## Verify in one minute

From a clean checkout, with Python 3.11+ and `git`. Aegis itself is not needed.

```sh
git clone https://github.com/exocognosis/aegis-pqc && cd aegis-pqc
python3 -m venv /tmp/aegis-verify && /tmp/aegis-verify/bin/pip install -q 'pqcrypto==1.0.0'
/tmp/aegis-verify/bin/python -I tools/aegis-verify.py bundle docs/demo/agent-link-unattended/attestation-wi-7d4a5d2e.json \
  --trust 3ef25ff308eda85725c86093460a608f16a9ef1fbdde594598e1f6db603f883d \
  --require-scope 08812d8e652db613909b29ba088d4300209b1e742138ab5b6e833ae909a1c4cd \
  --min-mutation-score 1.0 --max-equivalent 0 --min-mutants 10 \
  --base-commit 1a5f69cd --require-rollout staged
```

Success: the last line is `VERIFIED` and the exit code is 0. The JSON above it shows `"verdict": "SHIP"`, every check
`true`, and `"scope_override": false`. A different `--trust` fingerprint, or any change to a signed value (for example
the mutant `"killed"` count), prints `FAILED` with exit code 1.

What `VERIFIED` proves: the pinned key's ML-DSA-65 signature covers the whole canonical bundle; the signed inventory and
plan hashes match and the RFC 6962 Merkle root recomputes; and the signed claims meet your pins: scope hash, mutation
gate 12/12 killed with none equivalent, base commit `1a5f69cd`, `staged` rollout. It checks signed records; it does not
re-run the tests or fetch the target repository. The fingerprint is published in this repository, so it shows
which key signed, not who holds it. It does not tie the bundle to source code: `retree.py` does that (see [Verification notes](#verification-notes)).

| | |
|---|---|
| Target | https://github.com/Riccardo8888/agent-link @ `1a5f69cd361f49d251c8340c5d2046a0221d9de2` (MIT) |
| Work item | `wi-7d4a5d2e`: ED25519 -> HYBRID-ED25519-MLDSA65 (frame signatures in `link/crypto.py`), staged rollout |
| Verdict | **SHIP** on attempt 1 of 4, bundle format 1.3 |
| Gate states | CONTEXT_BUILT, PATCH_PROPOSED, PATCH_APPLIED, TESTS_PASS, PATCHED, MUTANTS_GENERATED, TESTS_PROPOSED, DIFF_TESTS_PASS, MUTANTS_KILLED, ATTESTED |
| Mutation gate | 12/12 killed, 0 equivalent (operators: accept-all 1, skip-length-check 1, pin-mode 8, drop-pqc-sign 1, strip-pqc-verify 1) |
| Gate wall time | 4070 s |
| Agent | `claude-opus-5-5`, a Claude Code subagent with a fresh context: 213,123 tokens, 59 tool calls, 19.4 min (`agent-usage.json`) |
| Model qualification | Not qualified in this configuration. The same model scored 6/15 single-shot on qualification scope v2 (2026-12-12, indicative, [run](../../../bench/qualification/2026-12-12-opus-5.5-in-app-v2/README.md)); its misses are a gate false positive (finding F) and a model API error (finding G). That run measures single-shot answers, not this agent-driven setup |
| Aegis | `2236cf75531542d005953dfca471fd1d83f5574b` (on `main`); Aegis itself made no model calls (provider `mcp-agent`) |
| Signer (ML-DSA-65) | `3ef25ff308eda85725c86093460a608f16a9ef1fbdde594598e1f6db603f883d` |
| Sandbox image | `sha256:c5e589b6ad83c107e78c42c7da51ccf28f26081bd17b482f91a35870c13b46c5` (`aegis sandbox build`, network-isolated) |
| Base tree_sha3 | `9f58e5323c1c91a3c923dc135da6a6846d99cb300b526c7457bcf6c8b0185588` (a clean checkout) |
| Head tree_sha3 | `6048b872e669752e60368081c02bd6aa22088313d70f0d4e3e0f387273d6c01b` (clean checkout + rollout helper + diff + new tests) |
| Merkle root | `7936e5be863e4047921ff0bda8327485db9667a613f34ad8c7ed6ea7542f790e` |

## Verification notes

- The scope pin comes from Aegis's own default scope document, not from the bundle. To recompute it at the run's
  commit: `python -c "from aegis.scope import load; print(load().sha3)"`.
- **Tie the bundle to source.** `retree.py` clones agent-link at the base commit and builds the head tree. It adds
  Aegis's rollout helper as `link/aegis_pqc_rollout.py`, applies the agent's diff from `submission.json`, and writes
  its test files. It then prints both `tree_sha3` values, which match the signed `subject.base` and `subject.head`.
  Run it from a checkout of aegis-pqc at `2236cf75` with Aegis installed:
  `python docs/demo/agent-link-unattended/retree.py /tmp/retree`.
- The MCP route gives the same answer: `aegis_verify` with this signer pinned returns `ok: true, verdict SHIP`.

## Reproduce the run

The harness is in `harness/`. Running it needs Docker, Python 3.11+, git, and an agent that can run shell commands.

1. `sh harness/setup.sh 2236cf75531542d005953dfca471fd1d83f5574b <run-dir>`. This clones Aegis and the target, makes
   a venv, generates a fresh signing key in `<run-dir>/home`, and builds the sandbox image.
2. Give the agent `harness/agent-brief.md` with `{RUN}` and `{HARNESS}` filled in (`agent-brief.resolved.md` is the
   resolved copy used here). The agent explores through `harness/tools.py`, which exposes read-only `scan`, `plan` and
   `context` (`tool-calls.jsonl` lists the calls it made). It drafts and tests in its own copy, then writes
   `submission.json`.
3. `<run-dir>/venv/bin/python harness/submit.py <run-dir> <run-dir>/submission.json <agent-label>`. This passes the
   submission unchanged to `AegisTools.qualify_patch`, which is what the `aegis_qualify_patch` MCP tool serves.
   `submission.sha256` is the hash of the file as submitted.
4. `sh harness/verify.sh <run-dir> <attestation>` runs the verifier command above against your own run.

A rerun produces a different signer key, timestamps, and most likely a different patch: agent output is not
deterministic. The gates and the verification steps stay the same.

**Human steps:** none between setup and SHIP. `setup.sh` ran twice. The first try failed at keygen, before any agent
or gate ran, because a clone directory named `aegis` shadowed the package. It was renamed `aegis-src` and setup was
rerun from an empty directory. The operator then only launched the subagent with the resolved brief and ran
`submit.py` on its `submission.json` unchanged.

**Agent read audit:** the subagent's transcript contains no reference to an earlier agent-link attempt, its patch or
its evidence. One deviation from the brief: it used the operator's scratch folder for its own files, and one `ls`
there listed an unrelated log file name.

## What the patch does and does not cover

- Frame signatures (`seal`, `unseal` and `verify_signature` in `link/crypto.py`) go through the staged-rollout helper.
  At the default mode, `accept-both`, wire bytes are unchanged and hybrid signatures are accepted. PQC protection starts
  when signers move to `AEGIS_PQC_SIGNATURE_MODE=sign-hybrid`, so the bundle records `protection_at_default: none`.
- The relay challenge and the gov/door and direct-transport signers stay classical. The agent said so in its PR
  summary (`submission.json`, `pr_summary`).
- Correction (2026-12-07): this bundle's eligible findings include the two relay-join findings (`RoomKeys`,
  `derive_room`) even though the relay stayed classical, so its claim set is broader than its patch. The one-command
  run in [`../agent-link-one-command/`](../agent-link-one-command/) keeps them out with a signed suppression.
- The new ML-DSA-65 key pair is stored in `identity.json` next to the Ed25519 key (`key_material_changes`).

## Files

| File | What it is |
|---|---|
| `attestation-wi-7d4a5d2e.json` | The signed bundle, byte-exact |
| `remediation-run.json` | Aegis's run record |
| `submission.json`, `submission.sha256` | The agent's submission (diff, test files, rationale, PR text) and its hash |
| `result-1.json` | What `qualify_patch` returned |
| `signer-fingerprint.txt`, `keygen.txt` | Bundle signer fingerprint; the anchor key fingerprints from setup |
| `aegis-commit.txt`, `sandbox-image-id.txt`, `pip-freeze.txt`, `target-origin.txt` | Environment pins |
| `agent-usage.json`, `tool-calls.jsonl`, `*-utc.txt` | Agent cost, its Aegis tool calls, timestamps |
| `agent-brief.resolved.md`, `harness/` | The brief the agent got, and the harness scripts |
| `retree.py` | Rebuilds both signed trees from public inputs |

**Left out on purpose:** the run's `home/` directory, which holds the private signing key, and the agent's scratch
copy of the repository.

**Edited:** `agent-brief.resolved.md`, `harness/agent-brief.md` and `keygen.txt` had the operator's local paths
replaced with `{RUN}`, `{HARNESS}` and `{AEGIS_REPO}`. None of these files is signed. The signed bundle is unedited.
Its `inventory.root` field records the absolute local directory the scan ran in, and that field is covered by the
signature. Aegis no longer records it: newer bundles carry `"root": "."` (see
[ATTESTATION-FORMAT.md](../../ATTESTATION-FORMAT.md)), and this bundle still verifies as published.

Code excerpts from agent-link in `submission.json` and `remediation-run.json` are under agent-link's MIT licence:
Copyright (c) 2026 Riccardo Bertamini and Niccolò Maria Pagano.
