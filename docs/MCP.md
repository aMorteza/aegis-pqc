# Aegis-PQC as an MCP server

`aegis mcp` exposes Aegis to an external coding agent (Claude Code, Cursor, Codex, any MCP client) over the Model
Context Protocol, stdio transport. The agent is the reasoning and editing layer: it writes the hybrid post-quantum patch
and the differential tests for one work item. Aegis is the verifier and signer, exactly as when it drives a model
itself: the guarded patch applier, the repository's tests and the agent's tests in the `--network none` sandbox, the
patch-derived mutation gate, and an ML-DSA-65-signed bundle that says SHIP only when the gate passes.

## Install and connect

```bash
pip install "aegis-pqc[mcp]"
aegis keygen                       # once: the signing key (or AEGIS_SIGNER=kms)
```

Claude Code:

```bash
claude mcp add aegis-pqc -- aegis mcp --workspace /path/to/repos
```

Cursor and other clients (`mcp.json`):

```json
{"mcpServers": {"aegis-pqc": {"command": "aegis", "args": ["mcp", "--workspace", "/path/to/repos"]}}}
```

Remediation runs tests in the Docker sandbox, so Docker must be available. The sandbox image is the engine default
(`aegis sandbox show` where available) or `--image`.

## Tools

| Tool | What it does |
|---|---|
| `aegis_scan(path, limit)` | Inventory: counts, ranked findings (stable IDs, confidence, HNDL/TNFL), paths to `inventory.json` and SARIF under `.aegis/mcp/scan/` |
| `aegis_plan(path)` | Work items and their eligibility under the pilot scope, attempts used, and why other findings are not planned |
| `aegis_context(path, work_item)` | The task, files, allowed paths and dependencies, a seed example, the patch and tests JSON schemas, and the requirements the gate enforces |
| `aegis_qualify_patch(path, work_item, diff, test_files, rationale, ...)` | Applies the agent's unified diff with the guarded applier, runs the existing and new tests in the sandbox and the mutation gate, and signs. Returns SHIP with the attestation path, or HOLD with deterministic feedback to revise |
| `aegis_verify(record, trusted)` | Verifies a signed record or bundle against pinned signer fingerprints (required): the signature and pin, plus the inventory, plan and Merkle hashes recomputed from a run record. Eligibility and policy flags: the standalone `tools/aegis-verify.py` |
| `aegis_explain_hold(verdict)` | What a HOLD verdict means and what to do |

A typical loop: `aegis_scan` → `aegis_plan` → `aegis_context` → write the diff and tests → `aegis_qualify_patch` → on
HOLD, read `feedback` and resubmit → on SHIP, apply the same diff to the repository (or open a PR with the run's
`tree/`), and give relying parties the attestation and the signer fingerprint for `aegis_verify` or the standalone
`tools/aegis-verify.py`.

## Rollout

The rollout strategy for Python Ed25519 signature items (every other item is cutover) is server configuration: `aegis mcp --rollout {staged,cutover}` (default: from
the scope, staged in pilot-v3). For staged items `aegis_context` also returns `rollout` (`strategy`, `helper_path`,
`import_line`) and `instructions` (the staged patch and test prompts), so the agent knows where the provided helper
goes, how to import it, and the per-mode test requirements (all four signature modes). Cutover items are unchanged.
No tool argument can select cutover: `rollout` is not an argument of any tool, and staged patches go through the same
helper-integrity and rollout-shape checks as any other.

## Guardrails

- **The agent cannot weaken verification.** No tool argument skips the mutation gate, enables network in the sandbox,
  swaps or overrides the scope, marks mutants equivalent, or verifies without a pinned key. `--sandbox none` exists
  only as an operator flag on the server command line (`--allow-unsandboxed` required), never as a tool argument.
- **The baseline is the committed tree.** The agent can edit the workspace, so in a git repository
  `aegis_qualify_patch` HOLDs while there are uncommitted changes (outside `.aegis/`), without using an attempt:
  edited or weakened existing tests can never become the baseline. Outside git, the directory is used as it is.
- **Workspace confinement.** Every path argument is resolved (symlinks included) and must stay inside `--workspace`
  (default: the current directory). Run artifacts go to `<workspace>/.aegis/mcp/`, which is never copied into a run,
  scanned or test-discovered.
- **Budget.** Patch attempts are counted per work item across calls (`--max-attempts`, default 4) in
  `$AEGIS_HOME/mcp-budgets.json`, outside the workspace. An ineligible item, a dirty tree, or a HOLD before the patch
  phase (failing baseline tests, dependency or sandbox errors) does not use an attempt. An operator resets with
  `aegis mcp --reset-budgets`.
- **Provenance.** The submitted patch, tests and PR text are recorded as signed inference leaves (bundle 1.1+) with
  provider `mcp-agent` and the agent name the client reports (self-reported, so treat it as a label, not identity).
- **The signing key stays where it is** (key file or KMS). The agent never sees it; a HOLD is signed as a HOLD.
- **stdout carries only MCP framing.** All logging goes to stderr.

The agent writes the differential tests, as a model does under `aegis remediate`. The gate keeps them honest: they
must pass on the migrated code, fail on the original and kill every patch-derived mutant.
