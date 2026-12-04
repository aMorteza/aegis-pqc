# AI-assisted remediation

`aegis remediate` migrates code that the four template patterns don't fit. A language model **proposes** a patch and
its tests; deterministic code **decides**. Nothing a model writes reaches a SHIP verdict without passing the same
guards, sandboxed tests and mutation gate as everything else, and every model call is recorded in the signed
bundle.

```mermaid
flowchart LR
    S[Scan + plan<br/>work items] --> R{Template fits?}
    R -- yes --> T[Template patch]
    R -- no / failed --> M[Model proposes<br/>patch]
    T --> G[Guarded applier<br/>paths, scope, lost findings]
    M --> G
    G --> D[Dependency phase<br/>+ existing tests]
    D --> X[Model writes<br/>differential tests]
    X --> K{Patch-derived<br/>mutation gate}
    K -- all killed --> SHIP[Signed bundle<br/>SHIP]
    K -- survivor / any failure --> F[Feedback, retry<br/>within budget]
    F --> M
    F -. budget spent .-> HOLD[HOLD + reason]
```

## Contents

- [Running it](#running-it)
- [Choosing a model provider](#choosing-a-model-provider)
- [What happens to a work item](#what-happens-to-a-work-item)
- [What is sent to the model](#what-is-sent-to-the-model)
- [What the signed bundle records](#what-the-signed-bundle-records)
- [Replaying without an API: answer books](#replaying-without-an-api-answer-books)
- [Qualifying a model](#qualifying-a-model)
- [Using your own coding agent (MCP)](#using-your-own-coding-agent-mcp)
- [Limits](#limits)

## Running it

```bash
pip install 'aegis-pqc[agents]'            # the Anthropic SDK, for the Claude providers
aegis keygen                               # bundle signing key; prints its fingerprint
aegis sandbox show                         # the sandbox image remediate will use

aegis remediate path/to/repo --out out/run --provider anthropic
python3 tools/aegis-verify.py bundle out/run/tree/.aegis/attestations/<work-item>.json --trust <fingerprint>
```

Each work item ends **SHIP** (with a signed bundle) or **HOLD** (with a reason). The run record is
`out/run/remediation-run.json`. The patched tree is `out/run/tree`, with each shipped item's bundle at
`.aegis/attestations/<work-item>.json`. [PILOT-RUNBOOK.md](PILOT-RUNBOOK.md) walks through review and verification. Aegis never pushes or opens a pull request:
a person reviews the patch and the model-written PR description.

Useful options (all in `aegis remediate --help`):

| Option | Default | Use |
|---|---|---|
| `--attempts N` / `--test-attempts N` | 4 / 3 | Patch and test retry budgets per work item. |
| `--scope FILE` / `--scope-override REASON` | built-in scope | What may be planned; see [PILOT-SCOPE.md](PILOT-SCOPE.md). An override is signed into the bundle, and verifiers reject it by default. |
| `--no-rule-first` | off | Always ask the model, even when a template fits. |
| `--sandbox docker` / `--image TAG` | docker, signed image | The test sandbox. `--sandbox none` needs `--allow-unsandboxed`. |
| `--answers DIR` | | Replay a recorded answer book instead of calling a provider ([below](#replaying-without-an-api-answer-books)). |

## Choosing a model provider

The same provider flags work for `aegis remediate` and `aegis qualify`. Credentials are read by the provider's own
SDK from its standard environment. Aegis ships no keys and stores none.

| Provider | Flags | Credentials |
|---|---|---|
| Claude API (default) | `--provider anthropic [--model claude-opus-5-5]` | `ANTHROPIC_API_KEY`; `ANTHROPIC_BASE_URL` for a gateway |
| Amazon Bedrock | `--provider bedrock --region <region>` | AWS credential chain; `pip install 'anthropic[bedrock]'` |
| Google Vertex AI | `--provider vertex --project <id> --region <region>` | Application Default Credentials; `pip install 'anthropic[vertex]'` |
| Microsoft Foundry | `--provider foundry` | `ANTHROPIC_FOUNDRY_API_KEY` and `ANTHROPIC_FOUNDRY_RESOURCE` |
| OpenAI-compatible (vLLM, Ollama, LM Studio, a gateway) | `--provider openai-compat --base-url <url> --model <name>` | `AEGIS_OPENAI_COMPAT_API_KEY` if needed. HTTPS only, except `http://localhost` / `127.0.0.1` |

The full table, with every environment variable and the network egress each one needs, is in
[PILOT-RUNBOOK.md](PILOT-RUNBOOK.md#model-provider).

Behaviour common to every provider:

- **Structured output.** Each call asks for JSON that matches a schema (patch, tests, PR description), and Aegis
  validates the reply again itself. A reply that isn't valid JSON for its schema is `invalid_output`, and the item
  retries within budget or HOLDs.
- **Refusals are a HOLD.** A refusal, or a patch that declines with an empty diff and a reason (for example a wire
  format pinned by a third party), is recorded as `refusal`. Truncated output is `max_tokens`. Provider, network and
  authentication errors are `provider_error`. None of them can produce a SHIP.
- **Server-side fallbacks** (Claude API only) are on by default, and the model that actually answered is recorded.
  `--no-fallbacks` turns them off.

## What happens to a work item

1. **Deterministic first.** If the item's findings all match one template pattern (`PY-ED25519-001`, `PY-X25519-001`,
   `GO-ED25519-001`, `RS-ED25519-001`) and its directory has that service shape, the template's output is tried as
   the patch, with no model call. If it fails any guard, the model gets the item with its full budget. Templates
   fit example-shaped services only, so most real code goes to the model. The model still writes the differential
   tests. Turn this off with `--no-rule-first`.
2. **Model patch.** The model gets the task, the migration policy, the allowed paths and dependencies, reference
   examples and the target files, and returns one unified diff.
3. **Guarded apply.** The diff may touch only the allowed paths. It must not edit existing tests, CI configuration
   or build files (`.github/`, `Makefile`, `Dockerfile`, `setup.py`, `conftest.py`, ...), and it must not lose any finding without migrating it. A diff that doesn't apply comes back with
   a diagnosis of the failing hunk.
4. **Dependencies and existing tests** run in the sandbox: the resolve phase (network through an allowlisting proxy)
   and then the test phase (`--network none`). The repository's own tests must pass before and after the patch.
5. **Model tests.** The model writes new differential tests: equivalence on valid inputs, rejection of tampered
   signatures or ciphertexts, and rejection of classical-only input.
6. **Mutation gate.** Aegis derives mutants from the lines the patch added: it removes the PQC verify call, makes
   verify return `True`, drops the PQC secret from the key combiner, shifts a signature slice by one byte, or
   disables a length check. Every mutant must be killed by the tests. A survivor is fed back to the
   model as a test failure.
7. **Verdict.** SHIP produces a bundle signed with your ML-DSA-65 key. HOLD records the reason in the run record:
   the [runbook's HOLD table](PILOT-RUNBOOK.md) explains each one.

Any failure (apply, tests, gate) is returned to the model as feedback on the next attempt, until the budget runs out.

### Large files

A target file over 40,000 characters is sent as an excerpt instead of HOLDing: the import block plus the smallest
enclosing function or class of each finding (Python, via `ast`), or a ±60-line window (other languages), with the
real line numbers. The diff is still applied to the real file by the guarded applier. A file that is too large even
as an excerpt HOLDs.

## What is sent to the model

- The system prompt for the operation (fixed in `aegis/inference/port.py`), the task, the policy, allowed paths and
  dependencies, reference examples, the target files (or excerpts) and feedback from the previous attempt.
- **Secrets are redacted first.** Private-key blocks, AWS access keys, Anthropic, OpenAI, GitHub and Slack tokens,
  JWTs, and quoted values assigned to names like `password`, `secret`, `token` or `api_key` are replaced with
  `<REDACTED:kind:hash>` before the text is hashed or sent. The redaction count is recorded. Redaction is
  pattern-based, so don't rely on it alone for code that embeds secrets in other forms.
- **Repository content is marked untrusted.** Every file, diff and feedback block is wrapped in a `<data nonce=...>`
  block with a fresh random nonce. The system prompt tells the model that nothing inside is an instruction.
  Whatever a comment in the repository says, the result still has to pass the gate.

Nothing else from the repository is sent: no git history, no other files, no environment.

## What the signed bundle records

Every model call, and every template patch, adds an `inference` leaf to the bundle's Merkle tree (bundle format 1.1 and
later; see [ATTESTATION-FORMAT.md](ATTESTATION-FORMAT.md)):

| Field | Meaning |
|---|---|
| `work_item`, `op` | Which item and which call (`propose_patch`, `propose_tests`, `describe_change`) |
| `provider` | `anthropic`, `bedrock`, `vertex`, `foundry`, `openai-compatible`, `answer-book`, `mcp-agent`, or `rule:<pattern>` for a template patch |
| `model_requested`, `model_answered` | The model asked for, and the one that actually answered (they differ after a fallback) |
| `schema_id` | The output schema the reply was validated against |
| `prompt_sha3`, `response_sha3` | SHA3-256 of the exact prompt and the raw reply. The text itself is not in the bundle |
| `redactions` | How many secrets were redacted from the prompt |
| `endpoint_host` | The hostname the call went to (never a scheme, path, query or credentials). Absent for calls with no network: answer books and templates |

These leaves are informative: verification does not depend on which model was used. They answer the auditor's
question "what wrote this code, and where did the prompt go?" with signed evidence.

## Replaying without an API: answer books

`--answers DIR` replaces the provider with a folder of recorded answers, one file per call:

```
DIR/01-propose_patch.request.json   written by Aegis: system prompt, user message, schema
DIR/01-propose_patch.json           the answer: the model's JSON reply, verbatim
```

A call whose answer is missing writes its request file and HOLDs. Answer it, then rerun: earlier calls replay from
their files, so the final run is a full deterministic replay. Use it to:

- qualify a model you can't reach through an API (for example in a chat app, one fresh conversation per request);
- re-run a past remediation for an auditor with no API key and no network;
- test changes to Aegis against a fixed model run.

`aegis remediate --answers DIR --answers-model NAME` replays one repository. `aegis qualify --answers DIR` replays a
fixture set (`DIR/<fixture>/NN-<op>.json`). Answers are bound to the exact prompts, so a change to a prompt or to the
engine invalidates the book. Deterministic-first is always off when replaying.

## Qualifying a model

`aegis qualify` runs a model against fixtures with a known right answer, and scores it. Some fixtures should SHIP
and pass hidden acceptance tests. Others should HOLD, for example a wire format pinned by a partner or keys held in
an HSM.

```bash
aegis qualify --out out/qualify --provider bedrock --region eu-west-1      # spends tokens on your account
```

Run it on the model and provider you intend to use before trusting their output on your own code. The latest
recorded run, Claude Opus 5.5 through an answer book, scored **13/14**
([bench/qualification/2026-12-03-opus-5.5-in-app-cd](../bench/qualification/2026-12-03-opus-5.5-in-app-cd/README.md)).
The one miss was a correct decline written as an empty diff. That case is now recorded as a refusal, but the run
has not been re-scored. It is indicative, not an API-run reference.

## Using your own coding agent (MCP)

`aegis mcp` serves the same pipeline to an external coding agent (Claude Code, Cursor or any MCP client) over stdio.
The agent writes the patch and tests; Aegis applies the same guards, sandbox and mutation gate, and signs the
result with provider `mcp-agent`. See [MCP.md](MCP.md).

## Limits

- **Alpha.** The gate proves that the tests catch the mutants Aegis derives from the patch. It does not prove the
  migration is complete or correct in every respect, so a person still reviews every patch.
- The built-in scope covers Python only ([PILOT-SCOPE.md](PILOT-SCOPE.md)). Go and Rust items run in qualification
  today, with `--sandbox none --allow-unsandboxed`, so run those only on code you trust.
- Redaction is pattern-based (see above).
- A model can be wrong. A wrong patch should end in HOLD, not SHIP: that is what the gate and qualification measure.
