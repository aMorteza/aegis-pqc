# Fleet planner: cross-repo graph and ordered rollout — design

Status: draft for approval, 2026-12-04. Gap A4 ("running across many repositories"), and layers 1 and 2 of the
target architecture: the risk and dependency graph, and the planner/coordinator.

**Stacked on #55** (staged wire-compatibility rollout), which this design builds on. This branch becomes a pull
request only after #55 merges, or after a rebase onto it.

## Why

Aegis now makes each repository's signature patch safe to deploy: modes, a signed rollout record, and the order of
steps. Those steps stop at the repository's edge, though, and the real constraint crosses repositories:

- every verifier of a signer must accept hybrid signatures, and hold that signer's ML-DSA key, before the signer
  emits them;
- every signer a verifier trusts must emit hybrid signatures, and its old signatures must have expired, before that
  verifier rejects classical ones.

Today a person works this out across the fleet by hand. The fleet planner makes the ordering deterministic, opens
the pull requests itself, and tracks the state. People stay at the two gates they own: merging pull requests and
confirming what is deployed.

## Decisions made with the user

1. **Edge source.** A manifest the operator maintains is the source of truth. Aegis suggests further edges from
   what it finds in code, and an operator confirms each one. Runtime telemetry is out of scope (non-goals).
2. **Autonomy.** Aegis plans the waves and opens the pull requests. People merge them and change the mode settings
   (or merge the config pull requests that change them). Aegis unlocks the next step only when the previous one is
   recorded as done.
3. **Shape.** An `aegis fleet` subsystem in the deterministic core, with MCP tools layered on top. Agents may drive
   the fleet, but cannot reorder it or skip a step.

## Goals

1. Model the fleet as a graph of services, each a signer, a verifier or both, joined by confirmed trust edges.
   Build it from a manifest plus confirmed suggested edges.
2. Compute, deterministically and per signer, which mode changes are allowed now and which are blocked, and why.
3. Open the pull requests for the next allowed step in each repository, idempotently, through the operator's own
   GitHub credentials. That means code pull requests through the existing pipeline, and config pull requests where
   the manifest says how.
4. Keep a tamper-evident ledger of fleet state: confirmed edges, the mode confirmed for each service, keys
   collected, and pull requests opened and merged.
5. Collect each signer's ML-DSA public key and generate each verifier's `AEGIS_PQC_PEER_KEYS` file.
6. Show fleet status in the CLI, in JSON, and on the existing dashboard.

## Non-goals

- Runtime telemetry: eBPF probes, mesh metrics, health endpoints, or querying a service for its live mode.
- Auto-merge, automatic mode changes, canary rollout, rollback triggers.
- Key-exchange (X25519) migration, the cleanup patch, and hybrid-encoding implementations in languages other than
  Python.
- Infrastructure and PKI agents (Terraform, Helm, KMS provisioning).
- A GitHub App. The operator's `gh` login is used.
- Concurrent writes across machines. One fleet directory is used at a time; a shared ledger service comes later.

## Anti-goals (a failure even if it works)

- **Out-of-order unlocking.** A signer moves to `sign-hybrid` while any verifier of it is unconfirmed, below
  `accept-both`, or missing its key. Or a verifier moves to `hybrid-only` before every signer it trusts is at
  `sign-hybrid` and that signer's longest signature lifetime has passed.
- **State an agent can fabricate.** An agent, through MCP or otherwise, records deployment state, confirms an edge
  or confirms a mode.
- **A ledger edited without detection.**
- **Silent spend.** Model calls across many repositories run without a dry-run preview and an explicit go-ahead.
- **Unknowns treated as safe.** An unknown external verifier, an unconfirmed suggested edge, or a non-Python service
  quietly counts as ready.

## Approaches considered

| | Approach | Trade-off | Outcome |
|---|---|---|---|
| A | **`aegis fleet` subsystem, deterministic, with MCP tools on top** | Most code. Testable offline. Keeps "agents propose, deterministic code decides" | **Chosen** |
| B | Agent-driven: MCP building blocks plus a playbook | Less code, but the ordering guarantee rests on an agent following instructions | Rejected |
| C | GitHub Actions in a central fleet repository, with state in issues | CI-native audit, but tied to Actions, hard to test, and duplicates A | Rejected; A's commands can run inside Actions later |

## Design

### 1. The manifest: `aegis-fleet.toml`

The manifest is TOML, read with the standard library's `tomllib`. Python ≥ 3.11 is already required, so there is
no new dependency. It is strict and fails closed on unknown keys, the same as scope loading.

```toml
version = 1
fleet = "payments"

[defaults]
provider = "anthropic"            # or bedrock/vertex/... — same provider options as `aegis remediate`
max_repos_per_run = 5

[[service]]
id = "token-issuer"
repo = "git@github.com:acme/token-issuer.git"   # or a local path
path = "."                                       # subdirectory, default "."
language = "Python"                              # non-Python => manual node (§6)
roles = ["signer"]
signer_ed25519_public_keys = ["9f1c…"]           # hex; anchors the peer-key file and suggested edges
max_signature_lifetime = "24h"                   # longest validity of anything it signs (tokens, webhooks)
external_verifiers = "none"                      # "none" | "unknown" | "known" (see §6)
mode_config = { file = "deploy/values.yaml", key = "env.AEGIS_PQC_SIGNATURE_MODE" }   # optional (§4)

[[service]]
id = "orders-api"
repo = "git@github.com:acme/orders-api.git"
language = "Python"
roles = ["verifier"]
peer_keys_config = { file = "deploy/peer-keys.json" }   # optional: where Aegis writes AEGIS_PQC_PEER_KEYS (§5)

[[trust]]                     # declared edges: verifier trusts signer
verifier = "orders-api"
signer = "token-issuer"
```

The fields above are the complete v1 schema. The service `id` is unique. Every trust edge names existing services
with the matching roles.

### 2. Suggested edges

`aegis fleet discover` scans each service's repository with the existing scanner and proposes `[[trust]]` edges it
cannot find in the manifest. Each suggestion carries its evidence:

- a verifier repository that contains, as a literal, a signer's `signer_ed25519_public_keys` value (raw hex,
  base64, or PEM);
- matching JWT `iss` or `kid` string literals, issued in a signer's repository and checked in a verifier's;
- an existing `AEGIS_PQC_PEER_KEYS` file in a verifier repository that contains a signer's key.

Suggestions are written to the ledger as `suggested`. `aegis fleet edge accept <verifier> <signer>` (CLI only)
moves one to `confirmed`, and `reject` records a rejection that is not suggested again. **Only declared or confirmed
edges count.** An open suggestion against a signer blocks that signer's `sign-hybrid` until someone resolves it,
because it may be a verifier that nobody listed.

### 3. Graph and unlock rules (the deterministic core)

`aegis/fleet/graph.py` builds `FleetGraph(services, edges)` from the manifest plus ledger-confirmed edges.
`aegis/fleet/planner.py` computes, for each service, its current recorded mode and its next allowed action, or the
reasons it is blocked. Waves are **per signer**, so one stalled service blocks only what depends on it.

Every service starts at `classical` (no patch) until its code pull request is merged and its mode is confirmed.
Mode ranks run `classical` < `accept-both` < `sign-hybrid` < `hybrid-only`.

| Action | Allowed when |
|---|---|
| **Code** (open the staged patch pull request) | Always, for an eligible Python service with no open or merged code pull request. Subject to `max_repos_per_run` |
| Any service → **`accept-both`** | Its code pull request is merged |
| Signer S → **`sign-hybrid`** | S is at `accept-both` **and** S's ML-DSA key has been collected **and** every confirmed verifier V of S (S itself included when it self-verifies) is confirmed at ≥ `accept-both` **and** has peer keys confirmed as deployed for the current file (§5: `confirm --peer-keys <sha3>` matching the file generated now; a merged pull request is not enough) **and** S has no open suggested edge **and** S's `external_verifiers` is not `unknown`, unless overridden (§6). A dual-role S also needs its own peer keys deployed for every signer it trusts, because at `sign-hybrid` its `verify()` raises without them |
| Verifier V → **`hybrid-only`** | V is at ≥ `accept-both` **and** every signer S that V trusts is confirmed at `sign-hybrid` **and** each such S's `max_signature_lifetime` has passed since S's `sign-hybrid` confirmation timestamp |
| A signer that verifies nothing → **`hybrid-only`** | It is at `sign-hybrid` and `self_verifies = false`. A self-verifying signer is a verifier of itself and follows the verifier rule above, lifetime included |

**Self-verification.** A service with role `signer` gets an implicit trust edge to itself unless the manifest says
`self_verifies = false`. A token service that checks its own tokens is the common case.

**Out-of-order confirmations.** `fleet confirm` always records what the operator says is deployed. It never refuses
a truthful report. If the report breaks an unlock rule (a mode ahead of what the plan allows, a downgrade, or a new
edge whose verifier is below its signer's mode), the entry is recorded with `out_of_order: true`. The planner then
emits `Action(kind="violation", ...)` naming the broken rule, and blocks every action that depends on it until the
operator resolves it (downgrades the offending service, or confirms the missing prerequisite). `status` shows
violations first.

**HOLDs.** A per-repository HOLD (the code pull request could not be produced) blocks:

- a held **verifier**: every signer it verifies;
- a held **signer**: only itself.

**One code pull request per service.** It bundles every work item that SHIPs for that service's `path`, with one
bundle per item. If any work item of a **verifier** HOLDs, the service counts as held, because an unpatched verify
path would reject hybrid signatures. For a signer-only service, the items that SHIPped still ship and the HOLD is
reported.

**Monorepos** are in scope. Several services can share a `repo` with different `path` values. Branch names carry
the service id: `aegis/<service>/pqc-staged` and `aegis/<service>/pqc-mode-<mode>`.

**Output.** `plan()` returns a list of `Action(service, kind, target_mode | None, blocked_by: list[str])` in a
deterministic order: topological (verifiers before signers at each stage), then by service id. `blocked_by`
reasons are human-readable and stable, so tests can assert them.

### 4. Pull requests: code and config

`aegis fleet next` executes the currently allowed actions. **Dry run is the default**: it prints the actions, the
repositories, and an estimate of the model calls. `--execute` performs them.

- **Code pull request.** For each service whose next action is `code`:
  - clone or update the repository into a fleet work directory;
  - run the existing per-repository pipeline (the `aegis remediate` orchestrator) with staged rollout;
  - on SHIP, push the branch `aegis/<service>/pqc-staged` and open a pull request whose body is the PR text #55
    already generates (the model's description plus the Rollout section), with the signed bundle committed at
    `.aegis/attestations/`;
  - on HOLD, record the HOLD and its reason. Nothing is pushed.
- **Config pull request.** For a mode change, where the service has `mode_config`: edit that one key (YAML, TOML,
  JSON or `.env`, by file extension), push `aegis/<service>/pqc-mode-<mode>`, and open a pull request. Without `mode_config`,
  the action is a checklist item for the operator, and progress needs `fleet confirm`.
- **Peer-key pull request.** Where a verifier has `peer_keys_config`: write the generated peer-key JSON (§5) and
  open a pull request. Otherwise Aegis writes the file to the fleet output for the operator to deploy.
- **Idempotence.** Before creating a pull request, look up an open pull request for the branch name. If one exists,
  update the branch and do not create another. The ledger maps action to pull request URL.
- **Interface.** `ForgeClient` is a protocol with `find_pr`, `push_branch`, `create_pr` and `pr_state`. It has two
  implementations: `GhCliForge` (shells out to `gh` and `git` with the operator's login) and `FakeForge` (local
  bare repositories, for tests).
- **Merge detection.** `fleet status` and `fleet next` refresh the state of every pull request from the forge. A
  merged code pull request moves the service to "code merged, awaiting `accept-both` confirmation". Deployment is
  never inferred from a merge; it always takes a confirmation.
- **Spend.** Provider settings come from `[defaults]` and can be overridden on the CLI. `--execute` refuses to make
  model calls beyond `max_repos_per_run` repositories. Model calls happen only under `--execute`.

### 5. Keys

- `aegis fleet key add <signer> <file>` (CLI) records a signer's exported ML-DSA-65 public key, the output of
  `pqc_public_key_bytes()`. Aegis checks that it is a valid ML-DSA-65 public key (1,952 bytes) and stores it in the
  ledger together with the signer's Ed25519 key it belongs to. If the signer has several Ed25519 keys, the command
  takes `--ed25519 <hex>`.
- **Peer keys count as ready only when confirmed deployed.** `aegis fleet confirm <verifier> --peer-keys <sha3>`
  records that the deployed peer-key file has that SHA3-256. The planner accepts it only while it equals the hash of
  the file `peer-keys` would generate now. A later edge, key addition or key rotation changes the hash, and the
  verifier drops back to "peer keys stale" until it is re-confirmed.
- `aegis fleet peer-keys <verifier>` generates that verifier's `AEGIS_PQC_PEER_KEYS` JSON from the collected keys
  of every signer it trusts, as `{"<ed25519 hex>": "<ml-dsa hex>"}`.
- **Limit carried over from #55.** A service that receives an injected Ed25519 key cannot export its ML-DSA key
  until its caller persists and passes the ML-DSA keypair. The planner shows this as a blocked reason
  (`key not collected`), and the runbook explains it.

### 6. Unknowns and manual nodes

- **`external_verifiers`.**
  - `none`: no verifiers outside the manifest.
  - `known`: they are listed as manifest services.
  - `unknown`: blocks `sign-hybrid` until `aegis fleet override <signer> external-verifiers --reason "..."` (CLI).
    The override is recorded in the ledger with the reason.
- **Non-Python services** (Go, Rust, and others) are **manual nodes**. Aegis opens no code pull request for them.
  The operator confirms their modes with `fleet confirm` as for any service, after making sure they dual-accept the
  `AEGIS-HYBRID-1` encoding. The ledger records that the confirmation was manual.
- A service whose repository HOLDs keeps its last confirmed mode. Its HOLD reason appears in `blocked_by`.

### 7. The ledger: `fleet-state.json`

The ledger is append-only and hash-chained. Each entry is
`{seq, at_utc, actor, kind, data, prev_sha3, entry_sha3}`:

- `actor` is the OS user plus `cli` or `mcp`;
- `entry_sha3` is the SHA3-256 of the canonical JSON of the entry without `entry_sha3`;
- `prev_sha3` chains to the previous entry.

**Every entry is signed** and records `signer_fp`. Two classes of key sign entries.

**Writer keys.** The existing ML-DSA-65 bundle key in `AEGIS_HOME`, used by the CLI or the MCP server. A writer key
may sign the automation kinds only:

- `edge_suggested`;
- `pr_opened`, `pr_merged`, `pr_closed`;
- `hold`.

**Operator keys** (user decision: a passphrase-protected key). They are the only keys that can sign the
operator-only kinds, which record facts about the real world:

- `edge_confirmed`, `edge_rejected`;
- `key_collected`;
- `mode_confirmed`;
- `override`.

How the operator key works:

- `aegis keygen operator` creates an ML-DSA-65 key pair. The private key is stored encrypted under a passphrase:
  scrypt (n = 2^17, r = 8, p = 1) derives a key that seals the private key with AES-256-GCM. Both are already
  available through `cryptography`.
- The passphrase is read **only from an interactive prompt** (`getpass`, with a real TTY required). There is no
  flag, environment variable or file for it. So an agent without a person present cannot produce a valid
  operator-only entry, even with a shell.
- In v1 the prompt appears once per operator-only command. Caching the unlocked key for a session is out of scope.
- The private key never leaves `AEGIS_HOME`. Its file permissions are 0600, as for the bundle key.

The manifest lists both trusted sets. More than one operator may be listed:

```toml
[ledger]
writers   = ["<bundle-key fingerprint>", ...]    # CLI and MCP automation entries
operators = ["<operator-key fingerprint>", ...]  # operator-only entries
```

**The manifest itself must be protected.** Adding a fingerprint to `operators` would otherwise let anyone grant
themselves operator rights. So the ledger's first entry, `genesis`, records the SHA3-256 of the `[ledger]` table and
is signed by an operator key. Changing the trusted sets requires `aegis fleet trust update`, an operator-only entry
signed by a key already in `operators`.

Every fleet command verifies the following before acting, and refuses on any failure:

- the hash chain;
- each entry's signature, against the right trusted set for its kind;
- the `[ledger]` table's hash, against the latest genesis or trust-update entry.

`aegis fleet verify` runs that check on its own.

There is one ledger per fleet, at `<fleet-dir>/fleet-state.json`. Writes take an exclusive file lock.

**Entry kinds:**

| Kind | Written by |
|---|---|
| `edge_suggested` | `discover` |
| `edge_confirmed` / `edge_rejected` | `edge accept` / `edge reject`, CLI only |
| `key_collected` | `key add`, CLI only |
| `pr_opened` / `pr_merged` / `pr_closed` | `next` and refresh |
| `hold` | `next` |
| `mode_confirmed` | `confirm`, CLI only. Fields: `mode`, `manual`, `peer_keys` |
| `override` | `override`, CLI only |

### 8. MCP

Read and plan tools, with agents allowed to call them:

- `aegis_fleet_status`
- `aegis_fleet_plan`
- `aegis_fleet_discover` (writes suggestions only)
- `aegis_fleet_next`, which runs as a dry run unless the **server** was started with `--fleet-execute`. No tool
  argument enables execution, the same rule as `--rollout`.

**No MCP tool can confirm an edge, record a key, confirm a mode, override, or update trust.** Those commands are
CLI-only. They also need the operator key's passphrase from an interactive prompt (§7), so having a shell is not
enough. Tests assert that no tool schema exposes them, and that a ledger entry of an operator-only kind signed by a
writer key is rejected.

### 9. Invariant change: Aegis opens pull requests

README, INFERENCE.md and the runbook currently say Aegis never pushes or opens a pull request. The new behaviour:

- Only `aegis fleet next --execute`, or an MCP server started with `--fleet-execute`, pushes branches and opens
  pull requests, always with the operator's own `gh` login.
- `aegis remediate` and every existing command keep the old behaviour.

Those three documents are updated to say this.

### 10. CLI summary

```
aegis keygen operator                    # passphrase-protected operator key (interactive)
aegis fleet init                         # writes a starter aegis-fleet.toml from a list of repos; genesis entry (operator)
aegis fleet trust update                 # operator only: change [ledger] writers/operators
aegis fleet discover                     # suggested edges -> ledger
aegis fleet edge accept|reject V S       # CLI only
aegis fleet key add S FILE [--ed25519 H] # CLI only
aegis fleet peer-keys V [--out FILE]
aegis fleet plan [--json]                # allowed and blocked actions, with reasons
aegis fleet next [--execute]             # dry run by default
aegis fleet confirm SERVICE MODE [--manual] [--peer-keys]   # CLI only
aegis fleet override S external-verifiers --reason R        # CLI only
aegis fleet status [--json]              # plus a fleet section on the dashboard
aegis fleet verify --trust FP            # ledger chain + signature
```

The working directory is `--fleet-dir` (default `.aegis-fleet/`), holding the ledger, the clones and the outputs.
The manifest path is `--manifest` (default `aegis-fleet.toml`).

## Testing

- **Fixture fleet.** Split the `staged_services` fixture into two local git repositories (signer and verifier), plus
  a third verifier and a Go manual node. Use `FakeForge` with local bare repositories. Run end to end, offline:
  `discover`, `edge accept`, `next --execute` (opens code pull requests using an answer book), simulated merges,
  `confirm`, `key add`, peer keys, `sign-hybrid`, lifetime elapsed, `hybrid-only`.
- **Planner tests.** A table of fleet states mapped to the expected `Action` lists and `blocked_by` reasons, one
  per unlock rule, including each anti-goal: out-of-order attempts are blocked with the right reason.
- **Ledger tests.** Editing, deleting or reordering an entry, a bad signature, an operator-only entry signed by a
  writer key, or an edited `[ledger]` table makes `verify` and every command refuse.
- **Operator key tests.** The passphrase is never read from a flag, environment variable or non-TTY stdin, so
  operator-only commands fail without a TTY. Tests inject a fake prompt through a seam that only the test harness
  can set (not reachable from the CLI). A wrong passphrase fails without leaking timing or partial output.
- **MCP tests.** No tool can confirm, record keys or override. `next` stays a dry run without the server flag.
- **Idempotence.** Running `next --execute` twice opens no duplicate pull requests.

## Left to the builder

- How clones are cached, and the layout of the work directory.
- The exact `blocked_by` wording. It must be stable and tested.
- The editors for each config file format. A small format-preserving edit is preferred. If a file can't be edited
  safely, fall back to the checklist and say so.
- The design of the dashboard's fleet section.
- The `fleet init` heuristics.
