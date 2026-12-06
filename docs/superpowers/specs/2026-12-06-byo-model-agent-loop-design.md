# Bring-your-own-model agent loop (Phase 1 of `aegis auto`)

Status: draft for approval. Date: 2026-12-06.

## Intent

A user runs Aegis from their own command line and powers it with a model they choose: Claude, an OpenAI or Codex
model, Gemini, or a local model. Nothing runs on a server Aegis controls. The user decides what code is scanned,
which model is used and what code changes. Aegis gives that model room to explore and retry, while deterministic
code keeps every security, test and attestation boundary.

Today the model path (`aegis remediate --provider …`) makes one structured call per step. The model sees only the
files the context builder picks, each retry is a fresh call with a feedback string, and several deterministic checks
end the run with a HOLD instead of letting the model correct itself. This phase replaces that with a bounded,
provider-neutral agent loop that Aegis runs.

## Goals

1. **Any model through two wire formats.**
   - The Anthropic Messages format covers Claude, directly or through Bedrock, Vertex or Foundry.
   - The OpenAI-compatible chat-completions format covers OpenAI and Codex models, Gemini (through Google's
     OpenAI-compatible endpoint), and local servers: Ollama, vLLM, LM Studio and llama.cpp.
2. **Aegis owns the loop.** It holds the conversation, offers read-only exploration tools, runs every check, and
   decides when to stop. Adapters only translate messages and tool calls.
3. **Self-healing within a budget.** A failure in any deterministic check before signing goes back to the model as a
   new turn, with the exact output, until the work item reaches SHIP or the turn budget runs out:
   - patch apply errors;
   - existing tests failing;
   - the rescan for classical calls left unmigrated;
   - the side-channel check;
   - the rollout-shape and wire-contract checks;
   - differential test failures;
   - surviving mutants.
4. **The audit trail is signed.** Every model turn and every tool call becomes evidence bound to the ML-DSA-65
   bundle.
5. **Local and offline friendly.**
   - Keys come from environment variables.
   - Endpoints must be https, or http on localhost, as today.
   - Recorded and answer-book ports replay full agent transcripts, so tests and `aegis qualify` stay offline and
     deterministic.

## Non-goals (this phase)

- Cross-file dependency clustering, more sandbox languages, and the `aegis auto` command with PR creation (phases 2
  to 4). This phase delivers the loop through the existing `aegis remediate` path; `aegis auto` will call it later.
- Launching a user's agent CLI (`claude -p`, `codex exec`, `gemini -p`). That remains possible through `aegis mcp`
  and is not changed here.
- Gemini's native API. The OpenAI-compatible endpoint covers it.

## Anti-goals (failure even if it works)

- The model can write files, run commands, reach the network, or read outside the run tree.
- A tool result or model turn carries a secret unscrubbed into a prompt or a record.
- Any gate is weakened, skipped or made advisory, or the agent can edit existing tests, CI files or the rollout
  helper. The guarded applier, sandbox and 100% mutation gate stay the only path to SHIP.
- A bundle verifies differently, or an existing verifier rejects a new bundle.

## Constraints

- Two-person team: smallest changes, small reviewable PRs, public APIs preserved.
- The existing `InferencePort` methods (`propose_patch`, `propose_tests`, `describe_change`) keep working, so the
  MCP path and today's recorded fixtures are unaffected.
- Fail closed. These all end in a HOLD with a machine-readable reason, never a partial SHIP:
  - an unknown tool, malformed arguments or an oversized result;
  - turn-budget exhaustion;
  - a provider error.
- Format 1.1 already signs inference records as leaves, and the Python verifier checks their count and the Merkle
  root, not their fields. New record kinds must keep that true. The aegis-attest Rust verifier behaves the same (see
  Open items, resolved), so no bundle format bump is needed.

## Approaches considered

| Approach | Trade-off | Decision |
|---|---|---|
| **Aegis runs a provider-neutral loop; two adapters translate native tool calls; JSON-action fallback for weak local models** | Aegis signs every turn and records token cost. Works headless and with local models. Needs tool-call support in two adapters. | **Chosen** by the user. |
| User's agent CLI runs the loop and calls Aegis over MCP | Cheapest (MCP exists, and the 2026-12-06 unattended run works this way), but Aegis cannot see or sign the agent's turns or tokens, and it depends on vendor CLI flags. | Not this phase; still available through `aegis mcp`. |
| Anthropic-only first | Smallest change, but fails the "any model" goal. | Rejected after the user asked for a generalized design. |

## Design (decided)

### Agent loop

- One conversation per work item and phase, in `aegis/remediate/agent_loop.py`. The phases are patch, tests and
  describe.
- **First user turn:** today's rendered request (task, policy, allowed paths and dependencies, rollout info,
  examples, and the context builder's files as a starting point), with the same nonce-delimited data blocks.
- **Each model turn** either calls exploration tools or calls exactly one submit tool:
  - `submit_patch`;
  - `submit_tests`;
  - `submit_description`;
  - `decline`, with a reason, which becomes a refusal HOLD.
- **Submit-tool arguments** are validated against the existing schemas (`aegis.patch_proposal.v1` and the others).
  Invalid arguments go back to the model as a tool error and use up a turn.
- **After a submission** the orchestrator runs the same checks as today. A retryable failure is appended as the
  next user turn with the deterministic output. Those are the failures listed in Goal 3.
- **Terminal HOLDs** stop at once and are never retried:
  - eligibility or scope;
  - baseline tests already failing;
  - dependency resolution or allowlist;
  - signer unavailable;
  - context too large;
  - refusal.
- **Budgets** are server configuration, never model input:
  - `max_turns` per phase (default 8);
  - `max_tool_calls` per turn (default 8);
  - `max_tool_result_bytes` (default 64 KiB);
  - a total token ceiling per work item (default unset).
- Today's `Budgets(patch_attempts, test_attempts)` map onto submit attempts within `max_turns`.

### Phase boundaries and retries (my calls, from the builder check)

- **Late patch checks reopen the patch conversation.** These checks run after the applier accepts a patch and before
  mutants are generated: the rescan, side-channel, rollout-shape and wire-contract checks. A failure in any of them
  is appended to the patch conversation as the next turn.
  - The tree rolls back to its state just after the rollout helper was installed.
  - The model resubmits a complete diff against the pristine tree, not a delta.
  - The applier, the existing tests, the late checks and mutant generation all run again from scratch.
- **Tests-phase failures stay in the tests conversation.** Differential failures and surviving mutants go back to the
  tests conversation only. The tests conversation cannot change the patch. If the model there judges the patch
  itself is wrong, it calls `decline` with a reason, which becomes a HOLD naming the work item for human review.
  There are no cross-phase loops in this phase.
- **Budgets.** `max_turns` applies per phase and per conversation. Reopening the patch conversation keeps counting
  that conversation's turns. The per-work-item token ceiling, when set, covers all three phases. Exhausting it
  stops the run with a `HOLD - budget: token ceiling` naming the phase.
- **JSON tool mode.** In `--tool-mode json` each model turn is exactly one action (one tool call or one submit), so
  `max_tool_calls` is effectively 1.
- **Guards are the existing ones.**
  - `submit_patch` arguments go through `patch.check`: no test files, CI paths, build files, `conftest.py` or
    rollout helper; no deletions, renames or binaries.
  - `submit_tests` files go through the existing new-test-file rules.
  - The agent loop adds no new path to the tree.
- **Replay.** A recorded transcript is keyed by `(work_item, phase)` and stores each turn's tool calls with their
  `arguments_sha3` and `result_sha3`.
  - A replay that calls a different tool, passes different arguments, or gets a different result hash (the tree
    differs) is a HOLD (`replay divergence`).
  - Existing per-op fixtures keep working on the single-shot path. The two formats coexist.
  - Test fixtures are written by hand, like today's answer books.
  - Recording live transcripts for `aegis qualify` is optional and uses the operator's own key or a local model.
    CI never needs a live key.

### Exploration tools

These live in `aegis/remediate/explore.py`. They are read-only, confined to the run tree, and use the same path rules
as the MCP `Workspace` (`..` and symlink escapes are refused, and `.git` and `.aegis` are hidden).

| Tool | Arguments | Returns |
|---|---|---|
| `list_files` | `glob?`, `limit?` | paths, sorted |
| `read_file_range` | `path`, `start?`, `end?` | numbered lines (capped) |
| `search_symbol` | `name`, `kind?` | definitions (Python AST; tree-sitter for other languages already scanned) |
| `find_references` | `name`, `path?` | call and import sites |
| `inspect_manifest` | none | detected manifests, declared dependencies, allowed dependencies for this item |

- Every result passes through `inference/scrub.py`. The redaction count is recorded.
- Results are capped at `max_tool_result_bytes`. Larger results are truncated with a marker.

### Adapters

- `BasePort` gains `converse(system, messages, tools, effort) -> AgentTurn`.
  - `AgentTurn` holds text, tool calls (`name`, `arguments`, `id`), stop reason, usage and the answering model.
  - The existing `_run` path is unchanged.
- **`anthropic_adapter.py`** maps Messages `tool_use` and `tool_result` blocks. It works for all four platforms.
- **`openai_compat.py`** maps chat-completions `tools` / `tool_calls` / `role: tool`.
  - New `--provider` aliases fill in defaults and keep `openai-compat` underneath:
    - `openai`: `https://api.openai.com/v1`, `OPENAI_API_KEY`.
    - `gemini`: Google's OpenAI-compatible base URL, `GEMINI_API_KEY`.
    - `ollama`: `http://localhost:11434/v1`, no key.
  - `--base-url`, `--model` and the key variable stay overridable.
- **`--tool-mode native|json`** (default `native`). In `json` mode the adapter sends no `tools` field. The model must
  answer with one JSON object, `{"tool": name, "arguments": {...}}`, which is parsed and validated identically. This
  is for local models with weak tool calling.
- **Recorded and answer-book ports** replay a stored list of `AgentTurn`s and check that each tool call matches the
  recorded one. A divergence is a HOLD, so replays stay deterministic.

### Evidence

- One inference record per model turn: `op: "agent_turn"`, plus the existing fields (`provider`, `model_requested`,
  `model_answered`, `prompt_sha3` over the canonical message history, `response_sha3`, `redactions`,
  `endpoint_host`). It also carries:
  - `phase`, `turn`;
  - `tool_calls`: a list of `{name, arguments_sha3, result_sha3, truncated}`;
  - `feedback_sha3`: a hash of the deterministic gate output that started this turn, if any.
- Submit tools are recorded as tool calls like any other. The existing per-op records (`propose_patch`, …) are no
  longer emitted on the agent-loop path.
- Token usage per turn goes into the run record (not signed), alongside a summary: turns, tool calls, retries by
  reason, total tokens. This feeds the run summary in the observability roadmap item.
- No new bundle field. The verifier's inference-count and Merkle checks cover the new records (see Constraints).

### CLI

- `aegis remediate <repo> --provider <p> [--model M] [--base-url URL] [--tool-mode native|json] [--max-turns N]`.
- Without the agent-loop flags behaviour is unchanged until the loop becomes the default, a separate decision after
  qualification.
- `--agent-loop` turns the loop on during the transition.

### Qualification

- `aegis qualify` gains agent-loop fixtures (recorded transcripts) and reports, per model:
  - SHIP rate;
  - turns and tool calls per work item;
  - retries by reason;
  - tokens per finding.
- Live qualification runs use the user's own keys or local server.

## Left to the builder

- Exact message-history canonicalization for `prompt_sha3`. It must be stable across adapters for the same turn
  content.
- Internal layout of `AgentTurn` and the replay file format, as long as replays are byte-for-byte deterministic.
- How `search_symbol` / `find_references` reuse the scanner's existing AST and tree-sitter parsing, rather than adding
  a new parser.
- Default numbers above may be tuned with qualification data. Changing a default is a reviewed change.

## Open items to confirm during planning

1. Resolved 2026-12-06: the aegis-attest Rust verifier (`crates/aegis-attest-core/src/verify.rs`, on `main` and on
   `feat/v12-anchor3-policy`) hashes each inference record's canonical JSON as a leaf and checks only the count, like
   the Python verifier. New records need no format bump. They must hold only strings, integers, booleans, null,
   lists and objects (no floats), so canonical JSON stays identical across verifiers.
2. Google's OpenAI-compatible Gemini endpoint supports `tools` with the JSON-schema arguments Aegis sends. If not,
   Gemini runs in `--tool-mode json`.
