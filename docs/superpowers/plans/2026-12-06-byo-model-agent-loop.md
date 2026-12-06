# Bring-your-own-model agent loop Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `aegis remediate --agent-loop` runs a bounded, tool-using, self-correcting agent on the user's own model (Claude, OpenAI/Codex, Gemini, local), with every turn signed into the bundle and every gate unchanged.

**Architecture:**
- `AgentLoopPort` implements the existing `InferencePort` methods (`propose_patch`, `propose_tests`, `describe_change`) on top of a stateful conversation per `(work_item, phase)`.
- The orchestrator keeps calling those methods. Its existing feedback strings become new turns in the same conversation.
- Adapters gain one method, `converse`, and translate a neutral message/tool-call format.
- Late patch checks become retryable only when the loop is on.

**Tech Stack:** Python 3.11+, stdlib `ast`/`re`/`json`, Anthropic SDK (existing optional extra), urllib-based OpenAI-compatible transport (existing), pytest.

**Spec:** `docs/superpowers/specs/2026-12-06-byo-model-agent-loop-design.md`

## Global Constraints

- Gates, guarded applier, sandbox, mutation gate (100%), signing: unchanged. The agent loop adds no new way to write to the tree.
- The single-shot path stays byte-for-byte the same when `--agent-loop` is off. All existing tests must pass unchanged.
- Inference records added by the loop hold only str, int, bool, null, list and dict values (no floats). No bundle format change; `inference_leaf_count` and the Merkle root cover them.
- Endpoints: https, or http on `localhost`/`127.0.0.1` (existing `OpenAICompatPort` rule). Keys only from environment variables.
- Every tool result and every feedback turn passes through `aegis.inference.scrub.scrub` before it enters a prompt.
- Defaults: `max_turns=8` per conversation, `max_tool_calls=8` per turn, `max_tool_result_bytes=65536`, `token_ceiling=None`.
- Fail closed. These all end in a HOLD through `PortError`, never in a partial result:
  - budget exhausted (`kind="budget"`);
  - replay divergence (`kind="replay_divergence"`);
  - `decline` (`kind="refusal"`);
  - adapter without tool support in native mode (`kind="unsupported"`).
- Commit attribution line: `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.

## Review Focus

1. **A tool path escapes the tree.** `read_file_range` given `../x`, an absolute path, a symlink out of the tree, or a path under `.git/` or `.aegis/` returns a tool error, never content. (Task 2 tests.)
2. **A secret in repository files or test output reaches the model unscrubbed.** A file containing an AWS-style key read through `read_file_range` or `find_references`, and feedback containing one, appear redacted. (Tasks 2 and 3 tests.)
3. **The model never submits.** It keeps exploring, or answers with plain text and no tool call. The loop ends with `HOLD - budget` after `max_turns`; it never loops forever or crashes. (Task 3 test.)
4. **A malformed or oversized tool call.** Unknown tool name, non-object arguments, more than `max_tool_calls` calls in one turn, or a result over `max_tool_result_bytes` each produce a tool error or a truncation marker and the loop continues. (Task 3 tests.)
5. **The off path.** With `--agent-loop` absent, late-check failures still HOLD immediately and run records are unchanged. (Task 7 test.)

---

### Task 1: Neutral agent types and `converse` on the port

**Files:**
- Modify: `aegis/inference/port.py`
- Test: `tests/test_agent_types.py`

**Interfaces:**
- Produces:
  - `ToolSpec(name: str, description: str, parameters: dict)`: frozen dataclass.
  - `ToolCall(id: str, name: str, arguments: dict)`: frozen dataclass.
  - `AgentTurn(text: str, tool_calls: tuple[ToolCall, ...], stop: str, usage: dict, model_answered: str, detail: str = "")`, where `stop` is one of `"tool_use"`, `"complete"`, `"refusal"`, `"max_tokens"`, `"other"`.
  - Neutral message dicts:
    - `{"role": "user", "content": str}`
    - `{"role": "assistant", "content": str, "tool_calls": [{"id", "name", "arguments"}]}`
    - `{"role": "tool", "tool_call_id": str, "name": str, "content": str}`
  - `BasePort.supports_tools: bool = False` and `BasePort.converse(system: str, messages: list[dict], tools: list[ToolSpec] | None, effort: str) -> AgentTurn`. The default raises `PortError("unsupported", "<adapter> has no tool calling; use --tool-mode json")`.
  - `Inferred.leaves: tuple[dict, ...] = ()`. Extra inference leaves for one call. Empty means use `meta.leaf()`.

- [ ] **Step 1: Write failing tests**

```python
def test_default_converse_is_unsupported():
    from aegis.inference.adapters import RecordedPort
    from aegis.inference.port import PortError
    with pytest.raises(PortError) as e:
        RecordedPort([]).converse("s", [{"role": "user", "content": "x"}], None, "high")
    assert e.value.kind == "unsupported"

def test_inferred_leaves_default_empty():
    from aegis.inference.port import Inferred, InferenceMeta
    m = InferenceMeta("op", "p", "m", "m", "s", "a", "b")
    assert Inferred(value={}, meta=m).leaves == ()
```

- [ ] **Step 2: Run** `pytest tests/test_agent_types.py -q`. Expected: FAIL (`converse` / `leaves` missing).
- [ ] **Step 3: Implement** the dataclasses, `supports_tools`, default `converse` and `Inferred.leaves` in `port.py`.
- [ ] **Step 4: Run** `pytest tests/test_agent_types.py tests/test_inference.py -q`. Expected: PASS.
- [ ] **Step 5: Commit** `feat(inference): neutral agent turn types and converse()`.

### Task 2: Read-only exploration tools

**Files:**
- Create: `aegis/remediate/explore.py`
- Test: `tests/test_explore.py`

**Interfaces:**
- Produces:
  - `TOOLS: list[ToolSpec]`. Five specs with JSON-schema parameters:
    - `list_files(glob?: str, limit?: int<=500)`
    - `read_file_range(path: str, start?: int>=1, end?: int)`
    - `search_symbol(name: str)`
    - `find_references(name: str, path?: str)`
    - `inspect_manifest()`
  - `class Explorer(root: str, allowed_dependencies: tuple[str, ...] = (), max_bytes: int = 65536)` with `run(name: str, arguments: dict) -> ToolResult`.
  - `ToolResult(content: str, redactions: int, truncated: bool, error: bool)`: frozen dataclass.
- Behaviour:
  - **Paths** are tree-relative. A path is refused with `error=True` if it is absolute, contains `..`, resolves outside `root` via `os.path.realpath`, or starts with `.git/` or `.aegis/`. Hidden from listings: `.git`, `.aegis`, `__pycache__`, `.pytest_cache`, `node_modules`, `.venv`.
  - **`read_file_range`** returns `"<n>: <line>"` lines. With no `end` it reads at most 400 lines. Binary files (NUL in the first 8 KiB) return an error.
  - **`search_symbol`**: Python files via `ast` (`FunctionDef`, `AsyncFunctionDef`, `ClassDef`, module-level `Assign` targets). Other files via the regex `\b(def|func|fn|function|class|struct|interface|type)\s+<name>\b`. Returns `path:line: kind name`.
  - **`find_references`**: word-boundary search `\b<name>\b` over text files (optionally one path). Returns `path:line: text` and stops at 200 hits.
  - **`inspect_manifest`**: lists present manifests (`pyproject.toml`, `requirements*.txt`, `setup.cfg`, `package.json`, `go.mod`, `Cargo.toml`), their dependency lines, and `allowed_dependencies`.
  - Every result goes through `scrub()`. If it is longer than `max_bytes` UTF-8 bytes it is cut, and `\n[truncated: <total> bytes]` is appended with `truncated=True`.
  - Unknown tool name or arguments failing the spec return `error=True` with a message naming the problem.

- [ ] **Step 1: Write failing tests** (tmp tree with `a/x.py` defining `def sign()`, `b/y.py` calling `sign(`, a symlink `link -> /etc`, `.git/config`, a file with `AKIA` + 16 uppercase chars):

```python
def test_read_refuses_escapes(tree):
    ex = Explorer(str(tree))
    for p in ("../x", "/etc/passwd", "link/hosts", ".git/config", ".aegis/k"):
        assert ex.run("read_file_range", {"path": p}).error, p

def test_symbols_and_references(tree):
    ex = Explorer(str(tree))
    assert "a/x.py:1: function sign" in ex.run("search_symbol", {"name": "sign"}).content
    assert "b/y.py:" in ex.run("find_references", {"name": "sign"}).content

def test_secrets_scrubbed_and_truncation(tree):
    ex = Explorer(str(tree), max_bytes=200)
    r = ex.run("read_file_range", {"path": "secret.txt"})
    assert "AKIA" not in r.content and r.redactions >= 1
    big = ex.run("find_references", {"name": "x"})  # tree seeded with many matches
    assert big.truncated and "[truncated:" in big.content

def test_unknown_tool_and_bad_args(tree):
    ex = Explorer(str(tree))
    assert ex.run("write_file", {}).error
    assert ex.run("read_file_range", {"path": 3}).error
```

- [ ] **Step 2: Run** `pytest tests/test_explore.py -q`. Expected: FAIL (module missing).
- [ ] **Step 3: Implement** `explore.py`. Validate arguments with `jsonschema` (already a core dependency) against each spec's `parameters`.
- [ ] **Step 4: Run** `pytest tests/test_explore.py -q`. Expected: PASS.
- [ ] **Step 5: Commit** `feat(remediate): read-only exploration tools for the agent loop`.

### Task 3: `AgentLoopPort`, the provider-neutral loop

**Files:**
- Create: `aegis/remediate/agent_loop.py`
- Test: `tests/test_agent_loop.py`

**Interfaces:**
- Consumes:
  - Task 1 types.
  - Task 2 `Explorer` and `TOOLS`.
  - Existing `render_user`, `system_prompt`, `SCHEMAS`, `validate`, `EFFORT`, `InferenceMeta`, `safe_host` and `_sha3` from `aegis.inference`.
- Produces:
  - `LoopBudgets(max_turns=8, max_tool_calls=8, max_tool_result_bytes=65536, token_ceiling: int | None = None)`: frozen dataclass.
  - `class AgentLoopPort(adapter, budgets=LoopBudgets(), tool_mode="native")`, implementing:
    - `describe() -> ModelDescriptor`: the adapter's, with `adapter_version + "+agent-loop-1"`.
    - `bind_tree(tree: str, allowed_dependencies: tuple[str, ...] = ()) -> None`.
    - `propose_patch(req)`, `propose_tests(req)` and `describe_change(req)`, each returning `Inferred[dict]`.
    - `summary(work_item: str) -> dict`: `{"turns": int, "tool_calls": int, "submits": int, "retries": int, "retry_reasons": {str: int}, "input_tokens": int, "output_tokens": int}`. The `retry_reasons` key is the first line of the feedback, cut to 80 characters.
  - `retries_late_checks = True` (class attribute the orchestrator reads, Task 7).

**Behaviour:**
- **Conversation key.** One conversation per `(req.work_item, phase)`, where phase is `patch`, `tests` or `describe`.
  - First call: system = `system_prompt(op, req)` plus a loop addendum (tools available; finish by calling exactly one submit tool or `decline`). First user message = `render_user(op, req)[0]`.
  - Later call with the same key: append a user message `"Aegis checks rejected your last submission:\n" + scrub(req.feedback)[0]`, and count one retry.
- **Submit tools by phase:**
  - `submit_patch` (parameters = `SCHEMAS["propose_patch"][1]`);
  - `submit_tests` (parameters = `SCHEMAS["propose_tests"][1]`);
  - `submit_description` (parameters = `SCHEMAS["describe_change"][1]`);
  - `decline(reason: str)`.
  - Exploration `TOOLS` are offered in every phase.
- **Turn loop.**
  - Before each model call, check budgets:
    - turns used in this conversation ≥ `max_turns` → `PortError("budget", f"{phase}: {max_turns} turns used")`;
    - work-item tokens ≥ `token_ceiling` → `PortError("budget", f"token ceiling {n} reached in {phase}")`.
  - Call `adapter.converse(system, messages, tools, EFFORT[op])`. In json mode, `tools=None` and the tool list is described in the system addendum.
  - Stop handling:
    - `refusal` → `PortError("refusal", detail)`;
    - `max_tokens` → `PortError("max_tokens", ...)`;
    - `other` → `PortError("invalid_output", detail)`.
  - **No tool call** (native) or **unparseable JSON** (json mode): append a user message `"Call one of the tools, or a submit tool."` and continue. This counts as a turn.
  - Calls beyond `max_tool_calls` in one turn get a tool error `"too many tool calls in one turn (max N)"`.
  - **Exploration calls** run through `Explorer.run`, and the result is appended as a tool message. In json mode it is a user message `"Result of <name>:\n<content>"`.
  - **Submit call:** validate the arguments with `validate(op, args)` and check `args.get("work_item") == req.work_item`.
    - Errors → tool error listing them; continue.
    - Valid → return `Inferred(value=args, meta=<InferenceMeta for the call, usage summed over its turns>, leaves=<this call's turn leaves>)`.
  - `decline` → `PortError("refusal", "declined: " + reason[:200])`.
- **json mode parsing.** The assistant text must be one JSON object `{"tool": str, "arguments": dict}`. It becomes `ToolCall(id=f"json-{turn}", ...)`.
- **Turn leaf.** One per model turn, with no floats:

```python
{"work_item", "op": "agent_turn", "phase", "turn": int, "provider", "model_requested", "model_answered",
 "schema_id": "aegis.agent_turn.v1", "prompt_sha3", "response_sha3", "redactions": int,
 "tool_calls": [{"name", "arguments_sha3", "result_sha3", "truncated": bool}],
 "feedback_sha3": str | None, "endpoint_host"?: str}
```

  - `prompt_sha3` = `_sha3(canonical_json({"model", "system", "messages", "tools": [t.name for t in tools]}))`.
  - `response_sha3` = `_sha3(canonical_json({"text", "tool_calls": [[c.name, c.arguments] for c in turn.tool_calls]}))`.
  - Use `aegis.attest.canonical_json`.

- [ ] **Step 1: Write failing tests** using a scripted fake adapter (`FakeAdapter(turns: list[AgentTurn])` that records `messages` it receives and sets `supports_tools=True`):

```python
def test_explore_then_submit_returns_proposal_and_leaves(tree, patch_req):
    port = AgentLoopPort(FakeAdapter([turn(call("read_file_range", path="auth/signer.py")),
                                      turn(call("submit_patch", **VALID_PATCH))]))
    port.bind_tree(str(tree))
    inf = port.propose_patch(patch_req)
    assert inf.value["diff"] == VALID_PATCH["diff"]
    assert [l["turn"] for l in inf.leaves] == [1, 2] and all(l["op"] == "agent_turn" for l in inf.leaves)
    assert not any(isinstance(v, float) for l in inf.leaves for v in l.values())

def test_feedback_continues_same_conversation(tree, patch_req):
    fake = FakeAdapter([turn(call("submit_patch", **VALID_PATCH)), turn(call("submit_patch", **VALID_PATCH))])
    port = AgentLoopPort(fake); port.bind_tree(str(tree))
    port.propose_patch(patch_req)
    port.propose_patch(replace(patch_req, feedback="tests failed: AKIAABCDEFGHIJKLMNOP"))
    last_user = [m for m in fake.seen[-1] if m["role"] == "user"][-1]["content"]
    assert last_user.startswith("Aegis checks rejected") and "AKIA" not in last_user
    assert port.summary(patch_req.work_item)["retries"] == 1

def test_budget_hold_when_model_never_submits(tree, patch_req):
    port = AgentLoopPort(FakeAdapter([turn(text="thinking")] * 9), LoopBudgets(max_turns=3))
    port.bind_tree(str(tree))
    with pytest.raises(PortError) as e:
        port.propose_patch(patch_req)
    assert e.value.kind == "budget" and "3 turns" in e.value.detail

def test_invalid_submit_and_unknown_tool_are_tool_errors(tree, patch_req): ...
    # turn 1: submit_patch with work_item mismatch; turn 2: call("rm_rf"); turn 3: valid submit → succeeds
def test_too_many_tool_calls_in_one_turn(tree, patch_req): ...   # 3 calls with max_tool_calls=2 → third gets error
def test_decline_is_refusal(tree, patch_req): ...                # kind == "refusal", detail starts "declined:"
def test_json_mode_parses_actions(tree, patch_req): ...          # adapter receives tools=None; text JSON actions work
def test_token_ceiling(tree, patch_req): ...                     # usage {"input_tokens": 600} per turn, ceiling 1000
```

- [ ] **Step 2: Run** `pytest tests/test_agent_loop.py -q`. Expected: FAIL.
- [ ] **Step 3: Implement** `agent_loop.py` as specified.
- [ ] **Step 4: Run** `pytest tests/test_agent_loop.py -q`. Expected: PASS.
- [ ] **Step 5: Commit** `feat(remediate): provider-neutral agent loop port`.

### Task 4: Recorded agent adapter (replay with divergence check)

**Files:**
- Create: `aegis/inference/adapters/recorded_agent.py`; export from `aegis/inference/adapters/__init__.py`
- Test: `tests/test_recorded_agent.py`

**Interfaces:**
- Produces:
  - `class RecordedAgentAdapter(BasePort)` with `supports_tools = True`.
    - Constructor: `__init__(turns: list[dict], model="recorded-agent-model")`.
    - Each turn dict: `{"text"?: str, "tool_calls": [{"name", "arguments", "expect_result_sha3"?: str}], "stop"?: str, "usage"?: dict}`.
  - `RecordedAgentAdapter.from_file(path: str)`. The file is JSON: `{"model": str, "turns": [...]}`.
  - `describe()` → `provider="recorded"`.
- Behaviour:
  - `converse` pops the next turn and returns it as an `AgentTurn`.
  - Before returning turn *k*, it checks the tool results the loop appended for turn *k-1*. If a recorded `expect_result_sha3` differs from `_sha3(content)` of that tool message, it raises `PortError("replay_divergence", "<tool> result differs at turn <k-1>")`.
  - An exhausted script raises `PortError("replay_divergence", "transcript exhausted")`.

- [ ] **Step 1: Write failing tests:**
  - Replay through `AgentLoopPort` succeeds when the expected hashes match.
  - Raises `replay_divergence` when the tree file differs from the one that produced the hash.
  - Raises `replay_divergence` when the script is exhausted.
  - `from_file` round-trip.
- [ ] **Step 2: Run** `pytest tests/test_recorded_agent.py -q`. Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Commit** `feat(inference): recorded agent adapter for deterministic replay`.

### Task 5: Anthropic adapter `converse`

**Files:**
- Modify: `aegis/inference/adapters/anthropic_adapter.py`
- Test: `tests/test_anthropic_converse.py`. Use a fake client object exposing `messages.create(**kw)` and `beta.messages.create(**kw)`, as existing adapter tests do.

**Interfaces:**
- Produces: `AnthropicPort.supports_tools = True` and `AnthropicPort.converse(...)`.
- Mapping:
  - Neutral user → `{"role": "user", "content": str}`.
  - Assistant → `{"role": "assistant", "content": [text block?, tool_use blocks {"type": "tool_use", "id", "name", "input"}]}`.
  - Consecutive neutral tool messages → one user message with `tool_result` blocks `{"type": "tool_result", "tool_use_id", "content"}`.
  - `tools=[{"name", "description", "input_schema": parameters}]`.
  - `output_config` carries effort only (no JSON-schema format).
  - Fallbacks beta is used exactly as `_complete` does.
- Response:
  - `stop_reason` `tool_use` → `"tool_use"`; `end_turn` → `"complete"`; `refusal` / `max_tokens` → same names; anything else → `"other"`.
  - Tool calls come from `tool_use` blocks. Text is the joined text blocks. Usage fields are as in `_complete`.
  - `tools=None` (json mode) sends no `tools` key.

- [ ] **Step 1: Write failing tests:**
  - Request shape: tool_result grouping, `input_schema`, no `format` in `output_config`.
  - Response parsing: a `tool_use` turn, an `end_turn` text turn and a refusal.
  - `tools=None` sends no tools.
- [ ] **Step 2: Run** `pytest tests/test_anthropic_converse.py -q`. Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `pytest tests/test_anthropic_converse.py tests/test_inference.py -q`. Expected: PASS.
- [ ] **Step 5: Commit** `feat(inference): tool calling in the Anthropic adapter (anthropic, bedrock, vertex, foundry)`.

### Task 6: OpenAI-compatible `converse` and provider aliases

**Files:**
- Modify: `aegis/inference/adapters/openai_compat.py`
- Test: `tests/test_openai_converse.py` (fake `transport(url, headers, body, timeout) -> dict`)

**Interfaces:**
- Produces:
  - `OpenAICompatPort.supports_tools = True` and `OpenAICompatPort.converse(...)`.
  - `PROVIDER_PRESETS: dict[str, dict]` in `openai_compat.py`:

```python
{"openai": {"base_url": "https://api.openai.com/v1", "api_key_env": "OPENAI_API_KEY"},
 "gemini": {"base_url": "https://generativelanguage.googleapis.com/v1beta/openai", "api_key_env": "GEMINI_API_KEY"},
 "ollama": {"base_url": "http://localhost:11434/v1", "api_key_env": "OLLAMA_API_KEY"}}
```

- Mapping:
  - system → `{"role": "system"}`.
  - Assistant → `{"role": "assistant", "content", "tool_calls": [{"id", "type": "function", "function": {"name", "arguments": json.dumps(args)}}]}`.
  - Tool → `{"role": "tool", "tool_call_id", "content"}`.
  - `tools=[{"type": "function", "function": {"name", "description", "parameters"}}]`.
  - No `response_format`.
- Response:
  - `finish_reason` `tool_calls` → `"tool_use"`; `stop` → `"complete"`; `length` → `"max_tokens"`; `message.refusal` → `"refusal"`; else `"other"`.
  - `function.arguments` that are not valid JSON → `ToolCall(arguments={"__invalid_json__": <first 200 chars>})`. The loop rejects it as a tool error through schema validation.

- [ ] **Step 1: Write failing tests:**
  - Request shape and tool message mapping.
  - A `tool_calls` response parsed.
  - Invalid arguments JSON gives the `__invalid_json__` marker.
  - Presets resolve the base URL and key env.
  - `http://` non-localhost is still refused.
- [ ] **Step 2: Run** `pytest tests/test_openai_converse.py -q`. Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Commit** `feat(inference): tool calling in the OpenAI-compatible adapter; openai, gemini, ollama presets`.

### Task 7: Orchestrator integration (leaves, tree binding, late-check retries, summary)

**Files:**
- Modify: `aegis/remediate/orchestrator.py`
- Test: `tests/test_agent_loop_orchestrator.py`

**Interfaces:**
- Consumes: Task 3 `AgentLoopPort` (`bind_tree`, `summary`, `retries_late_checks`); Task 4 `RecordedAgentAdapter`.
- Produces:
  - `ItemRun.agent: dict | None = None`. Set from `port.summary(w.id)` when the port has `summary`.
  - The three call sites that do `it.inference.append(inferred.meta.leaf(w.id))` become `it.inference.extend(inferred.leaves or [inferred.meta.leaf(w.id)])`.
  - `Orchestrator._late_check_reason(pre, tree, w, it, now) -> str | None`. It runs, in today's order, the rescan, side-channel and rollout-shape checks, records their `it.findings_left` / `it.wire_contract` / `it.rollout_shape` fields exactly as today, and returns the `"HOLD - …"` verdict text of the first failure **without** transitioning state. The existing `_side_channel_hold` and `_rollout_shape_hold` keep their signatures and behaviour by delegating to it.
- Behaviour in `_run_item_in`:
  - After the helper install, if the port has `bind_tree`, call `self.port.bind_tree(tree, ALLOWED_DEPS.get(w.language, ()))`. Then snapshot the tree to `post_helper` (a temp copy).
  - Loop:
    - `diff = self._patch_phase(..., feedback=fb)`. `_patch_phase` gains `feedback: str = ""` as its initial feedback.
    - On `None`, return.
    - `reason = self._late_check_reason(...)`.
    - If there is a reason, `getattr(self.port, "retries_late_checks", False)` is true and `it.attempts < self.budgets.patch_attempts`: transition `it.to("RETRY", reason)`, restore the tree from `post_helper`, set `fb = reason` and continue the loop.
    - If there is a reason and no retry: transition HOLD with that verdict, exactly as today.
  - Without the loop port, the flow is identical to today: first late failure → HOLD.

- [ ] **Step 1: Write failing tests:**
  - **Off path:** the existing late-check HOLD tests still pass unmodified (run `tests/test_remediate.py`). Add one assertion test: with `RecordedPort`, a side-channel patch HOLDs with no `RETRY` transition. Reuse the side-channel diff construction from `tests/test_wire_contract.py`.
  - **Retry:** `AgentLoopPort(RecordedAgentAdapter(...))` on the `wrapper` fixture (`rollout="cutover"`). The first `submit_patch` is a side-channel diff, then `submit_patch` the good diff (`make_diff(before, after)`), then `submit_tests` with `WRAPPER_STRONG`, then `submit_description`. Assert:
    - `verdict == "SHIP"`;
    - a `RETRY` transition whose detail starts with `HOLD - wire contract`;
    - `it["agent"]["retries"] >= 1`;
    - `len(it["inference"]) == b["inference_leaf_count"]`;
    - the standalone verifier (`tools/aegis-verify.py`, loaded as in `test_bundle_v11_binds_subject_and_inference_and_verifies_standalone`) returns ok with the `aegis_home` key.
  - **Budget:** a script that keeps submitting the side-channel diff ends `HOLD - wire contract…` after `patch_attempts`.
- [ ] **Step 2: Run** `pytest tests/test_agent_loop_orchestrator.py -q`. Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `pytest tests/test_agent_loop_orchestrator.py tests/test_remediate.py tests/test_rollout_install.py tests/test_mcp.py -q`. Expected: PASS.
- [ ] **Step 5: Commit** `feat(remediate): agent loop in the orchestrator; late checks retry when the loop is on`.

### Task 8: CLI wiring, qualify rows and docs

**Files:**
- Modify: `aegis/cli.py` (`--provider` choices, `_make_port`, the remediate/qualify parser, Orchestrator construction at line ~497)
- Modify: `aegis/qualify.py` (row fields)
- Modify: `docs/INFERENCE.md`; README "AI-assisted remediation" section (one paragraph and the command table)
- Create: `changes/agent-loop.added.md` per `changes/README.md` (never edit `CHANGELOG.md`)
- Test: `tests/test_cli_agent_loop.py`

**Interfaces:**
- Consumes: Tasks 3, 4, 6.
- Produces:
  - New flags:
    - `--provider` choices add `openai`, `gemini`, `ollama`;
    - `--agent-loop`;
    - `--tool-mode {native,json}` (default `native`);
    - `--max-turns N` (default 8);
    - `--max-tool-calls N` (default 8);
    - `--token-ceiling N` (default none);
    - `--agent-transcript FILE`, which implies `--agent-loop` and replays with `RecordedAgentAdapter.from_file`.
  - `_make_port(a)`:
    - Preset providers require `--model` and build `OpenAICompatPort(preset base_url or --base-url, a.model, api_key_env=preset key env)`.
    - With `--agent-loop`, the adapter is wrapped in `AgentLoopPort(adapter, LoopBudgets(...), a.tool_mode)`.
    - `--agent-loop` with `--answers` exits 2 with `--answers replays single-shot runs; use --agent-transcript for agent-loop replay`.
  - `qualify` rows add `turns`, `tool_calls`, `retries` from `it.get("agent") or {}` (0 when absent), and the summary prints their means.
- Docs:
  - `docs/INFERENCE.md` gains an "Agent loop (bring your own model)" section. It covers:
    - provider table: anthropic, bedrock, vertex, foundry, openai, gemini, ollama, openai-compat;
    - key env vars;
    - `--tool-mode json` for weak local models;
    - budgets;
    - what is signed (agent_turn leaves);
    - that gates are unchanged.

- [ ] **Step 1: Write failing tests:**
  - `aegis remediate <wrapper fixture> --agent-transcript <tmp transcript> --sandbox none --allow-unsandboxed --rollout cutover` SHIPs, and the run record has `agent_turn` leaves.
  - `--provider gemini` without `--model` exits 2.
  - `--agent-loop --answers DIR` exits 2.
  - Qualify rows contain `turns`.
- [ ] **Step 2: Run** `pytest tests/test_cli_agent_loop.py -q`. Expected: FAIL.
- [ ] **Step 3: Implement** flags, port wiring, qualify fields, docs and the changelog fragment.
- [ ] **Step 4: Run** the full suite, `pytest -q`. Expected: all pass (≥ 1413 existing plus new).
- [ ] **Step 5: Commit** `feat(cli): --agent-loop with bring-your-own-model providers; docs`.

### Task 9: Live smoke check (operator-run, no CI key)

**Files:**
- Create: `scripts/agent-loop-smoke.sh`

**Interfaces:**
- Consumes: Task 8 CLI.
- Produces: a script that runs `aegis remediate tests/fixtures/remediation/wrapper/before --out "$OUT" --agent-loop --provider "$PROVIDER" --model "$MODEL" --sandbox none --allow-unsandboxed --rollout cutover`, then verifies the bundle with `tools/aegis-verify.py --trust <fp>` and prints the turns, tool calls and token totals.

- [ ] **Step 1: Write the script.** It must exit non-zero unless the verdict is SHIP and verification passes, and must print which provider and model ran.
- [ ] **Step 2: Run it locally with Ollama (`--provider ollama --model <local model>`) if available.** Record the result in the PR description. No CI job; no committed keys.
- [ ] **Step 3: Commit** `chore: agent-loop live smoke script`.
