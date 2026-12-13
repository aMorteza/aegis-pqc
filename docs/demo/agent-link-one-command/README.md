# Agentic PQC migration, working prototype: one command on agent-link (2026-12-07)

## Verify in one minute

From a clean checkout, with Python 3.11+ and `git`. Aegis itself is not needed.

```sh
git clone https://github.com/exocognosis/aegis-pqc && cd aegis-pqc
python3 -m venv /tmp/aegis-verify && /tmp/aegis-verify/bin/pip install -q 'pqcrypto==1.0.0'
/tmp/aegis-verify/bin/python -I tools/aegis-verify.py bundle docs/demo/agent-link-one-command/run3-ship/attestation-wi-7d4a5d2e.json \
  --trust ba5ff965a1a6629647122d0bf8972dcf01f8399078f065ac76919b0448932081 \
  --require-scope 08812d8e652db613909b29ba088d4300209b1e742138ab5b6e833ae909a1c4cd \
  --min-mutation-score 1.0 --max-equivalent 0 --min-mutants 10 \
  --base-commit 02d2c33 --require-rollout staged
```

Success: the last line is `VERIFIED` and the exit code is 0. The JSON above it shows `"verdict": "SHIP"`, every check
`true`, and `"scope_override": false`. A different `--trust` fingerprint, or any change to a signed value (for example
the mutant `"killed"` count), prints `FAILED` with exit code 1.

What `VERIFIED` proves: the pinned key's ML-DSA-65 signature covers the whole canonical bundle; the signed inventory and
plan hashes match and the RFC 6962 Merkle root recomputes; and the signed claims meet your pins: scope hash, mutation
gate 13/13 killed with none equivalent, base commit `02d2c33`, `staged` rollout. It checks signed records; it does not
re-run the tests or fetch the target repository. The fingerprint is published in this repository, so it shows
which key signed, not who holds it. Base commit `02d2c33` is the operator commit on top of upstream `1a5f69cd` (see below).

**Status: working prototype.**
- **What ran:** the full agentic pipeline, from a single command, on a real third-party repository. That one command covered scan, plan, model-driven patch and tests, sandboxed gates, mutation gate and a signed attestation.
- **What it produced:** a post-quantum migration that a third party can verify with a standalone tool.
- **What it has not shown:**
  - working at scale, or across many repositories and languages;
  - an independent model process carrying a migration to SHIP without a human in the loop;
  - external audit.

The limits are set out in full under [What this does not prove](#what-this-does-not-prove).

This folder holds three runs on the same target: two that held and one that shipped. Everything needed to check them is here, except the signing key.

| | |
|---|---|
| Target | https://github.com/Riccardo8888/agent-link @ `1a5f69cd` (MIT), plus one operator commit `02d2c331` (see below) |
| Command | `aegis remediate ws/agent-link --agent-loop --tool-mode json --provider openai-compat --sandbox docker` ([`run3-ship/run.sh`](run3-ship/run.sh)) |
| Work item | `wi-7d4a5d2e`: ED25519 -> HYBRID-ED25519-MLDSA65 (frame signatures in `link/`), staged rollout |
| Result | **SHIP** on the 2nd patch attempt. Bundle format 1.3, signed with ML-DSA-65 (FIPS 204) |
| Mutation gate | 13/13 killed, 0 equivalent, required 100% (operators: accept-all 1, skip-length-check 2, pin-mode 8, drop-pqc-sign 1, strip-pqc-verify 1) |
| Standalone verifier | **VERIFIED** (`tools/aegis-verify.py`; Aegis itself is not needed) |
| Findings migrated | 16 Ed25519 findings. 2 relay-join findings are kept out by a signed, human-declared suppression |
| Aegis | `d015d207` ([#64](https://github.com/exocognosis/aegis-pqc/pull/64), stacked on [#63](https://github.com/exocognosis/aegis-pqc/pull/63)) |
| Model | `claude-opus-5-5`, answering through a loopback file relay (see [Model](#model-how-the-llm-was-connected)) |
| Model qualification | Not qualified in this configuration. The same model scored 6/15 single-shot on qualification scope v2 (2026-12-12, indicative, [run](../../../bench/qualification/2026-12-12-opus-5.5-in-app-v2/README.md)); its misses are a gate false positive (finding F) and a model API error (finding G). That run measures single-shot answers, not this agent-driven setup |
| Signer (ML-DSA-65) | `ba5ff965a1a6629647122d0bf8972dcf01f8399078f065ac76919b0448932081` |
| Sandbox image | `sha256:6a2d0f785d9f31e6497539347cb659dd39df428e84c91cdc2a8610440d29eb6c` (network-isolated Docker) |
| Base / head tree_sha3 | `9f58e532…0185588` / `2ec93534…6ef054d5` |
| Merkle root | `f1a908c78b590577934314a63620ab3d92eb45cf43b56de215e2e665095aab64` (26 leaves, RFC 6962, SHA3-256) |
| Wall time | 2026-12-07 13:51:45Z to 15:11:44Z (80 min). Model calls took 353 s in total; most of the rest was sandboxed test and mutant runs |

## What the pipeline did, in order

1. **Scan.**
   - The scan found 20 Ed25519 findings in 55 files.
   - It read `.aegis/suppressions.json` and recorded the file's SHA3 and the two applied IDs in the inventory. The inventory hash is signed into the bundle.
2. **Plan.**
   - Findings were grouped into two work items.
   - The X25519 key-exchange item is outside pilot scope `aegis-pilot@3` and was held without any model call.
3. **Agent loop (model-driven).**
   - The model explored the code through Aegis's read-only tools and asked for the dependency manifest.
   - It then proposed a patch. Aegis's rollout-shape gate refused the first one, because the ML-DSA calls were not inside the callables passed to the rollout helper. The model fixed this and the second patch was accepted.
4. **Guarded apply.**
   - The patch was applied through the guarded applier.
   - The suppressed relay lines were protected, so a patch touching them would have been refused.
5. **Tests in the sandbox.**
   - The baseline passed and the patched tree passed.
   - The model wrote `tests/test_pqc_hybrid_frames.py`, and the differential tests passed.
6. **Mutation gate.**
   - Aegis generated 13 mutants that break the migration: accepting any signature, skipping the length check, pinning the mode, dropping the PQC signature, and stripping PQC verification.
   - The new tests killed all 13.
7. **Describe and attest.**
   - The model wrote the PR description.
   - Aegis built and signed the bundle, which records:
     - the eligible findings;
     - the scope;
     - the rollout steps and risks;
     - the dependency resolution;
     - five inference leaves, each with the model's requested and answered identity.

## The three runs

| Run | Aegis | Target input | Model path | Result |
|---|---|---|---|---|
| [1](run1-hold/) | `ca0fd134` (main at the time) | agent-link `1a5f69cd` | `claude -p` CLI shim, a separate model process | **HOLD - refusal** |
| [2](run2-hold/) | `c34c44f8` (pre-rebase build of #63) | agent-link `1a5f69cd` | `claude -p` CLI shim | **HOLD - refusal** |
| [3](run3-ship/) | `d015d207` (#64 on #63) | `1a5f69cd` + operator commit `02d2c331` | file relay to the operator's Claude desktop session | **SHIP, VERIFIED** |

**Runs 1 and 2 held for a correct reason.**
- **What the model saw:** work item `wi-7d4a5d2e` bundles 18 Ed25519 findings in `link/crypto.py`. Two of them, `RoomKeys` and `derive_room`, sign the relay join proof, and an external relay server verifies that proof as raw Ed25519.
- **What it did:** the model, a separate `claude -p` process with no human in the loop, declined the whole item. Its reason was that the item included a signature with an externally fixed wire format.
- **Why that is right:** a patch that changed the join proof would have broken interoperability with relays that are not upgraded. Each refusal is recorded in that run's `remediation-run.json` and `shim-transcript.jsonl`.

**Run 3 differs in exactly two inputs.**
1. **A human decision, declared and signed.**
   - The operator commit `02d2c331` adds `.aegis/suppressions.json` ([copy](run3-ship/suppressions.json)).
   - It keeps the two relay-join findings out of the migration, with this record:
     - **Reason:** the relay must change first.
     - **Expiry:** 2027-06-30.
     - **Author:** a placeholder operator identity.
   - This is a different input from runs 1 and 2, and it was chosen by a person, not by the model.
   - Aegis records it in the signed inventory (`suppressions.sha3 e8f562ad…`, two IDs applied). It also refuses any patch that changes the suppressed lines.
2. **A clearer brief** ([#64](https://github.com/exocognosis/aegis-pqc/pull/64)).
   - The patch prompt now names the item's own findings and the findings kept out, with their reasons.
   - It says the kept findings must be left classical and are not a reason to decline.
   - Run 3 also includes [#63](https://github.com/exocognosis/aegis-pqc/pull/63). Before that fix, the agent saw key-type annotations as `<REDACTED>`.

Run 3 had an earlier attempt that ended `HOLD - provider_error` on the first call, with no model output. The `claude` CLI's API credit had run out. It is not counted as a result ([`NOTE-attempt1.txt`](run3-ship/NOTE-attempt1.txt)).

## Model: how the LLM was connected

Aegis is designed so the user supplies the LLM; nothing is installed on a client's server. In all three runs Aegis spoke to an OpenAI-compatible endpoint on `127.0.0.1:8765`, and Aegis stayed the agent: it owned the tools, the gates and every decision to apply, test, or refuse.

- **Runs 1 and 2:** [`claude_cli_shim.py`](run1-hold/claude_cli_shim.py) turned each request into a `claude -p` call. Claude Code's own tools were switched off, so the model saw only what Aegis sent it.
- **Run 3:** that CLI's API credit was exhausted, and the operator chose not to change its login. [`relay_shim.py`](run3-ship/relay_shim.py) instead wrote each request to a file and waited for a reply file. The operator's Claude desktop session (Opus 5.5) wrote those replies.
  - It worked only from the relay content: no direct reads of the target repository and no running of target code.
  - It used the host only to look up the `pqcrypto` API and to syntax-check its own edits.
  - There were 5 calls:

    | Call | Phase | Time | What happened |
    |---|---|---|---|
    | 1 | Patch | 110 s | Manifest request |
    | 2 | Patch | 63 s | Patch, refused by the rollout-shape gate |
    | 3 | Patch | 29 s | Patch, accepted |
    | 4 | Tests | 127 s | New test file |
    | 5 | Describe | 24 s | PR description |

  - The complete prompts and replies are in [`relay-transcript.jsonl`](run3-ship/relay-transcript.jsonl).
  - The signed bundle records this honestly: every inference leaf carries `model_answered: "claude-opus-5-5 (Claude desktop session via file relay)"`.

## What the patch does

The full diff is in [`run3-ship/patch.diff`](run3-ship/patch.diff). It touches 5 files, with 406 lines added and 9 removed. `.aegis/` and agent-link's runtime `.conv/` output are excluded.

- **Rollout helper.** `link/aegis_pqc_rollout.py`, added by Aegis, reads `AEGIS_PQC_SIGNATURE_MODE`. The modes are `classical`, `accept-both` (the default), `sign-hybrid` and `hybrid-only`.
- **Signing and verification** (`link/crypto.py`):
  - **Sealing:** `seal` signs through `rollout.sign`.
  - **Hybrid format:** a hybrid signature is `AEGIS-HYBRID-1 || u16 len || Ed25519 sig || ML-DSA-65 sig`. It sits where the 64-byte signature was, with no new wire field.
  - **Opening:** `unseal` picks the signature length from the prefix.
  - **Verifying:** `_verify` goes through `rollout.verify`, using the peer's ML-DSA key from `AEGIS_PQC_PEER_KEYS`.
- **Keys** (`link/identity.py`): each device's ML-DSA-65 key pair is created when first needed. It is stored in `identity.json` beside the Ed25519 key, under the existing lock.
- **Frame wiring:** `link/envelope.py` passes the identity's PQC secret key into `seal`.
- **Tests:** `tests/test_pqc_hybrid_frames.py` covers:
  - all four modes;
  - tampering with either half of a hybrid signature;
  - the too-short boundary;
  - key persistence;
  - the `seal_frame` wiring.
- **Left alone:** the relay join proof (`RoomKeys`, `derive_room`) stays classical.

## Reproduce

1. Clone the target at `1a5f69cd`.
2. Apply the operator commit's `suppressions.json`.
3. Start one of the shims on port 8765 and run [`run3-ship/run.sh`](run3-ship/run.sh).

A new run is signed by your own key, so its bundle will verify against your own key's fingerprint, not this one.

## What this does not prove

This is why the status is "working prototype" and not more.

- **Scope of the demonstration.**
  - The demonstration covers one repository, one language (Python) and one policy: Ed25519 to hybrid Ed25519 + ML-DSA-65 signatures.
  - The X25519 key-exchange item, which would move to ML-KEM-768, is outside pilot scope and was not attempted. The command therefore exits with code 1.
- **Who answered as the model in the SHIP run.**
  - In run 3, a Claude session answered every request, with a person operating that session.
  - The runs that used an independent model process (1 and 2) ended in a correct refusal, not a SHIP.
  - The 2026-12-06 demo ([`../agent-link-unattended/`](../agent-link-unattended/)) did use an independent subagent with a fresh context to reach SHIP. That run drove Aegis's tools directly, not through the one-command path.
  - A one-command SHIP driven by an unattended model process is still to be shown.
- **Human input.** The suppression is a human decision. It is declared, signed, expiring and protected, but it was a necessary input for the SHIP.
- **Protection at the default setting.**
  - The bundle records `protection_at_default: none`. With the default `accept-both` mode the wire is unchanged, and PQC protection starts only when signers move to `sign-hybrid`.
  - Until `hybrid-only` is set, a classical-only signature is still accepted. That is the downgrade window.
  - Hybrid signatures grow from 64 B to about 3.4 KB.
- **No upstream review.** The patch has not been reviewed by agent-link's maintainers, run in production, or audited by a third party.
- **What the mutation gate shows.** It shows the new tests detect the 13 generated breakages. It is not a proof that the cryptography is used correctly.
- **Known gap.** The rescan's function-scope companion check did not flag `keys.room_auth_sk.sign`, which is bound through a dataclass annotation. The relay path was kept classical by the suppression, not by that check.
- **Correction to the 2026-12-06 bundle.** That bundle lists the two relay-join findings as eligible, but the relay stayed classical, as its README says. Its claim set is therefore broader than its patch. Run 3's bundle lists only the 16 findings it migrated, and records the two relay findings as suppressed.

## Files

| Path | What it is |
|---|---|
| `run3-ship/attestation-wi-7d4a5d2e.json` | The signed SHIP bundle |
| `run3-ship/remediation-run.json` | Aegis's run record: items, verdicts, gate results, inference metadata |
| `run3-ship/patch.diff` | Base `02d2c331` to the patched tree |
| `run3-ship/relay-transcript.jsonl`, `relay-calls.jsonl` | Every prompt and reply, and per-call timing |
| `run3-ship/suppressions.json`, `target-suppression-commit.txt` | The human-declared input and its commit |
| `run3-ship/relay_shim.py`, `wait_req.py` | The file relay used as the model endpoint |
| `run{1,2}-hold/` | The two HOLD runs: run record, `claude -p` shim, full transcripts, logs |
| `*/run.sh`, `env.sh`, `keygen.txt`, `pip-freeze.txt`, `sandbox-image-id.txt`, `signer-fingerprint.txt`, `aegis-commit.txt` | How each run was set up. Local paths are replaced with `<run>` or `<local>` |

Not published: each run's `home/` (it holds the signing key), the virtualenvs, and the cloned workspaces.
