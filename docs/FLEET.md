# Fleet planner

`aegis fleet` orders a PQC signature rollout across many repositories. A single repository's staged patch (modes,
signed rollout record) is covered in [PILOT-RUNBOOK.md](PILOT-RUNBOOK.md). The ordering constraint crosses
repositories:

- every verifier of a signer must accept hybrid signatures, and hold that signer's ML-DSA key, before the signer
  emits them;
- every signer a verifier trusts must emit hybrid signatures, and its old signatures must have expired, before that
  verifier rejects classical ones.

The planner computes that order deterministically, opens the pull requests (only under `--execute`), and records
state in a signed ledger. People keep the two gates they own: merging pull requests, and confirming what is
actually deployed. Aegis never infers deployment from a merge.

Design: [the spec](superpowers/specs/2026-12-04-fleet-planner-design.md). MCP tools: [MCP.md](MCP.md#fleet).

## Quick start

```bash
aegis keygen bundle            # writer key (CLI and MCP automation entries)
aegis keygen operator          # passphrase-sealed operator key (interactive)
# put both fingerprints in aegis-fleet.toml [ledger], then:
aegis fleet init               # genesis entry (operator passphrase)
aegis fleet discover           # suggested edges
aegis fleet plan               # allowed and blocked actions, with reasons
aegis fleet next               # dry run: what would be done, no pushes, no model calls
aegis fleet next --execute     # push branches and open pull requests with your own gh login
```

`aegis fleet init --from-repos REPO...` writes a starter manifest (every service a Python verifier, `[ledger]`
filled from your keys) if none exists; edit roles, keys and trust edges before relying on it.

Common options: `--manifest` (default `aegis-fleet.toml`) and `--fleet-dir` (default `.aegis-fleet/`, holds the
ledger, clones and outputs). Exit codes: 0 ok, 1 other error, 2 usage or manifest error, 3 ledger verification
failure, 4 key error (no TTY, wrong passphrase, missing key), 5 forge conflict or error in `next`.

## Manifest reference: `aegis-fleet.toml`

TOML, strict: unknown keys are an error.

| Key | Meaning |
|---|---|
| `version` | Must be `1` |
| `fleet` | Fleet name |
| `[defaults]` | `provider` (`anthropic`, `bedrock`, `vertex`, `foundry`, `openai-compat`), `model`, `region`, `project`, `base_url`, `max_repos_per_run` (default 5, integer >= 1). CLI model options override these |
| `[[service]]` `id` | Unique; `[a-z0-9][a-z0-9._-]{0,62}` |
| `repo` | Git URL or local path. Pull requests go through `gh`, which needs a forge-hosted repository: for a local path, `next --execute` reports a forge error instead of opening one (dry runs and `discover` work) |
| `path` | Subdirectory of the repo (default `.`). Several services may share a repo with different paths (monorepo) |
| `language` | Anything but `Python` makes a **manual node**: no code pull request, you confirm its modes with `--manual` |
| `roles` | `["signer"]`, `["verifier"]` or both |
| `signer_ed25519_public_keys` | Hex Ed25519 keys the signer signs with; anchor the peer-key file and discovery |
| `max_signature_lifetime` | Longest validity of anything the signer signs, `<n>[smhd]` (e.g. `24h`) |
| `external_verifiers` | `none`, `known` (listed as services) or `unknown` (blocks `sign-hybrid` until overridden) |
| `self_verifies` | Signers only, default true: the signer is an implicit verifier of itself. Set `false` if it has no verify path |
| `mode_config` | `{ file, key }`: where the mode setting lives (YAML, TOML, JSON or `.env`); enables config pull requests |
| `peer_keys_config` | `{ file }`: where `AEGIS_PQC_PEER_KEYS` JSON is written; enables peer-key pull requests |
| `[[trust]]` | `verifier`, `signer`: a declared edge (the verifier trusts the signer) |
| `[ledger]` | `writers` and `operators`: lists of key fingerprints (see below) |

`file` paths are relative to the repository root. Only declared or operator-confirmed edges count.

## Operator key and threat model

Operator-only ledger entries record facts about the real world: `genesis`, `trust_update`, `edge_confirmed`,
`edge_rejected`, `key_collected`, `mode_confirmed`, `override`, `graph_ack`. They are signed only by the **operator key**, an
ML-DSA-65 key whose secret is sealed with AES-256-GCM under a scrypt-derived key (n=2^17, r=8, p=1), stored in
`AEGIS_HOME` with mode 0600. Automation entries (`edge_suggested`, `pr_opened`, `pr_merged`, `pr_closed`, `hold`)
are signed by a **writer key**, the normal bundle key, which cannot sign operator kinds.

The passphrase is read only from an interactive prompt: no flag, environment variable or file, and a TTY is
required. It is asked once per operator command; nothing is cached. The real protection is that only a person
knows the passphrase. A pty wrapper can satisfy the TTY check, so the TTY test is not the guarantee: without the
passphrase an agent cannot add an operator entry to an existing ledger, and replacing the whole ledger is refused on
every machine that has pinned its genesis (see [Ledger and verification](#ledger-and-verification)). Python cannot
zeroise memory, so the unsealed secret is kept in local scope only and dropped right after signing.

The writer and operator sets are recorded in the ledger itself, and the `[ledger]` table's hash is bound by
`genesis` and `trust_update`. Hand-editing `[ledger]` to add yourself as an operator is refused for the existing
ledger. Deleting the ledger and writing a new genesis signed by your own key is refused by the genesis pin on every
machine (and `AEGIS_HOME`) that has already seen the original; a machine that has never seen it trusts it on first
sight. After a legitimate edit, run `aegis fleet trust update` (signed by a currently recorded operator); it checks
the chain only, since the edited manifest no longer matches the ledger by design.

## Unlock rules

Modes run `classical` < `accept-both` < `sign-hybrid` < `hybrid-only`. Every service starts at `classical`. Waves
are per signer, so a stalled service blocks only what depends on it.

| Action | Allowed when (`blocked_by` text if not) |
|---|---|
| Code pull request | Python service with no open or merged code PR. A closed one may be retried. Limited by `max_repos_per_run` |
| `accept-both` | Code PR merged (`code pull request not merged`). Manual nodes need nothing here, only your confirmation |
| Signer `sign-hybrid` | Signer at `accept-both` (`<S> below accept-both`); its key collected (`key not collected`); every other verifier V of it at `accept-both` (`verifier V below accept-both`), not held (`verifier V held`), with peer keys confirmed for the current file (`verifier V peer keys not confirmed` or `stale`); no open suggested edge (`open suggested edge V`); `external_verifiers` not `unknown` unless overridden (`external verifiers unknown`); and, if it trusts signers itself, their keys collected (`signer T key not collected`) and its own peer keys current (`peer keys not confirmed` or `stale`) |
| Verifier `hybrid-only` | At `accept-both` (`<V> below accept-both`); every signer it trusts at `sign-hybrid` (`signer S not at sign-hybrid`) and that signer's `max_signature_lifetime` elapsed since its `sign-hybrid` confirmation (`signature lifetime of S not elapsed`); no open suggested edge as verifier |
| Signer `hybrid-only` | Signer at `sign-hybrid` (`<S> not at sign-hybrid`). A self-verifying signer (the default) is its own verifier and so also waits the signature lifetime. With `self_verifies = false` it waits for nothing else |
| Peer-key file | Offered when a verifier's current peer-key file differs from the confirmed one |

Also: a held service carries `held: <reasons>` on its own mode actions (its code action stays allowed as the retry;
it reruns only when the repo head changed). Unknown, suggested or unconfirmed verifiers block; they are never
treated as ready. If any work item of a service with a verify path HOLDs (a verifier, or a self-verifying signer), the service counts
as held; it also counts as held when nothing ships.

**Manifest graph binding.** Every operator entry records `graph_sha3`, the hash of the manifest graph it was
signed against: per service its id, repo, path, language, roles, signer keys, `max_signature_lifetime`,
`external_verifiers` and `self_verifies`, plus every `[[trust]]` edge (order-independent; `mode_config` and
`peer_keys_config` are not part of it). Only `genesis`, `trust_update` and `graph_ack` **acknowledge** a graph; the
other operator entries (`confirm`, `key add`, `edge`, `override`) record it for audit and acknowledge nothing. When
the current manifest's graph differs from the acknowledged one, every mode and peer-key action is blocked with
``manifest graph changed since it was last acknowledged — review and run `aegis fleet ack-graph` ``, and `status`
says so on its first line. So deleting an edge, setting `external_verifiers = "none"` or `self_verifies = false`, or
shortening a lifetime never unlocks a step by itself, and a routine `confirm` does not clear the block (a step it
reports while blocked is flagged out of order). Code pull requests are not affected. Review the manifest change,
then run `aegis fleet ack-graph` (operator passphrase; writes a `graph_ack` entry). Automation (writer key, MCP)
cannot acknowledge a graph. A ledger written before this field existed has no acknowledged graph and is not checked
until its next `trust update` or `ack-graph`.

**Violations.** The planner recomputes two invariants from current state on every call, so a violation clears by
itself when the state is fixed:

- I1: a signer at `sign-hybrid` or above has its key collected, and every verifier of it (itself included) is at
  `accept-both` or above, not held, with current confirmed peer keys, and no open suggested edge names it;
- I2: a verifier at `hybrid-only` has every trusted signer at `sign-hybrid` or above, and it is in violation
  while it was confirmed before that signer's `sign-hybrid` time plus `max_signature_lifetime` and that lifetime has
  not yet elapsed; this clears automatically once the lifetime passes.

`fleet confirm` records what you report even when it breaks a rule (the entry is flagged `out_of_order`); it never
refuses a truthful report. Violations are listed first in `plan` and `status`, and a `violation at <service>`
reason blocks dependants until you fix it (downgrade the service or confirm the missing prerequisite).

## Ledger and verification

`<fleet-dir>/fleet-state.json` is append-only and hash-chained. Each entry has `seq`, `at_utc`, `actor`
(OS user plus `cli` or `mcp`), `kind`, `data`, `prev_sha3`, `entry_sha3`, and is **signed** (ML-DSA-65) by a key in
the trusted set for its kind. Writes take an exclusive file lock.

Every command except `init`, `verify`, `trust update` and `repin` verifies the whole ledger first and refuses on
failure: the chain, each signature against the right set, the head anchor and genesis pin below, and the manifest's
`[ledger]` table against the latest `genesis` or `trust_update`. `aegis fleet verify` runs the check alone (exit 3 on
failure) and prints the genesis hash and signer. Without `--trust` the result is **self-consistent only**. With
`--trust <operator fingerprint>` it also requires that fingerprint (case and spaces ignored) to be one of the
**genesis** entry's operators, the root of trust, **and** to have signed at least one entry of the chain. Each
signature covers the entry's `seq` and `prev_sha3`, so an entry signed by that key proves the prefix up to it is
genuine; a forged genesis can list the real operator next to the forger's key but cannot carry its signature. So an
operator added later by a `trust update` does not pass, and neither does a genesis operator that has never signed an
entry (pass the fingerprint of the operator who signed the genesis or a later operator entry). Remaining first-sight
limit: `--trust` vouches for the prefix up to that operator's last signed entry; later entries are only as good as
the trusted keys that signed them, and on a machine that has never seen the ledger a genuine ledger cut back to an
earlier point (dropping later operator facts) still passes. The pin and the head anchor protect machines that have
seen it.

A valid prefix of a valid chain is valid, so truncation is caught by a **head anchor**: after each successful
verify or append the head is written to `AEGIS_HOME/fleet-anchors/` (0600) and a shorter or diverging ledger is
refused.

A whole replacement ledger (new genesis) has no anchor of its own, so the first verify or `init` on a machine also
writes a **genesis pin**, `AEGIS_HOME/fleet-pins/<hash>.json` (0600): the fleet name, the fleet directory's real
path and the path as you named it (without resolving symlinks), the genesis hash, the genesis operators and their
public keys where known. Pins are matched by fleet directory, by either path, so renaming the fleet does not avoid
them, and neither does moving the directory aside and putting a symlink (or a symlinked parent) to another
directory at the same path. The ledger and lock files must never be symlinks, and a fleet directory that is itself
a symlink must still point at the target recorded in its pin (after a legitimate move, `aegis fleet repin`). Every command then refuses a ledger with another genesis
(`ledger genesis differs from the one pinned on this machine — possible replacement`), and a missing or empty ledger
for a pinned directory.

After a legitimate rebuild (the ledger was lost and `aegis fleet init` wrote a new genesis, which leaves the old pin
in place), run `aegis fleet repin`: it verifies the new ledger and the manifest, then asks for the passphrase of an
operator key listed in the **pinned** operators (any other key is refused before the prompt), signs
`AEGIS-FLEET-REPIN-v1 || genesis hash`, checks that signature against the pinned key and moves the pin. Nothing is
written to the ledger.

Limits: the anchor and the pin are per machine and per `AEGIS_HOME`. Someone who can rewrite the fleet directory
**and** both `AEGIS_HOME` files can still roll back or replace the ledger; a machine that has never seen the ledger
trusts it on first sight; moving the fleet directory is first sight for the new path. Reads take the ledger lock
too, so a command waits while an operator command sits at its passphrase prompt.

| Entry kind | Written by | Class |
|---|---|---|
| `genesis`, `trust_update` | `init`, `trust update` | operator |
| `edge_suggested` | `discover` | writer |
| `edge_confirmed` / `edge_rejected` | `edge accept` / `edge reject` | operator |
| `key_collected` | `key add` | operator |
| `mode_confirmed` | `confirm` (fields: mode, manual, peer-keys hash) | operator |
| `override` | `override` | operator |
| `graph_ack` | `ack-graph` | operator |
| `pr_opened`, `pr_merged`, `pr_closed`, `hold` | `next`, status refresh | writer |

## Pull requests (`aegis fleet next`)

**Dry run is the default**: it prints actions, repositories and the model-call estimate, makes no model call, no push and
no pull request. `next` (and `status`) still refresh the state of known pull requests from the forge and may record
`pr_merged` / `pr_closed` writer entries, and a dry run clones or fetches into the work directory to count work
items. `--execute` performs the actions, with your own `gh` and `git` identity. The cap `max_repos_per_run`
(`--max-repos` overrides) counts only code actions that run the model.

- **Code PR** `aegis/<service>/pqc-staged`: the existing remediation pipeline with staged rollout, signed bundle at
  `.aegis/attestations/`. On HOLD nothing is pushed; the HOLD and its reason are recorded. A failure after the
  model ran and before the push (the shipped tree deletes a file, a recorded file is missing, a path runs through a
  symlink) is also a HOLD, so the next run skips the service until its default branch moves instead of paying for
  the model again. If the push or pull request fails after a SHIP, the run is kept
  (`<fleet-dir>/work/runs/<service>/fleet-shipped.json`, keyed by the default-branch commit it ran on): the next run
  on the same commit retries only the push and pull request, with no model call and outside `max_repos_per_run`; a
  moved default branch discards it and runs normally.
- **Config PR** `aegis/<service>/pqc-mode-<mode>`: edits the one `mode_config` key. Without `mode_config`, or when
  the file cannot be edited safely (block scalars, symlinks, anything ambiguous), the action is a checklist item.
- **Peer-key PR** `aegis/<service>/pqc-peer-keys`: writes the `AEGIS_PQC_PEER_KEYS` JSON. Without
  `peer_keys_config` the file goes to `<fleet-dir>/work/peer-keys/<service>.json` for you to deploy.

A config or peer-key pull request is safe when it is opened, but can sit open while the fleet changes (a verifier
is downgraded, an edge appears, the manifest graph changes). Their bodies say: Run `aegis fleet plan` immediately
before merging; do not merge if this step is blocked. `status` and `plan` (text and `--json`
`blocked_pull_requests`) list every open mode or peer-key pull request whose step is now blocked, right after the
violations: `open PR <url> for <service> <mode> — now blocked: <reasons>`.

Safety properties: only files the pipeline recorded (run record intersected with the tree diff) are pushed, and any
extra change is a hold; repository hooks are disabled; pushes use an exact-SHA force-with-lease, so another
person's commits are never overwritten (a conflict is reported instead); a rerun finds the existing PR rather than
opening a second. After a crash, an existing branch or PR is adopted only with proof (the local branch equals the
remote, or the remote equals the recorded head), before any model call. `status` and `next` refresh PR states and
record merges.

`aegis fleet next --answers DIR` replays recorded answer books offline (no API calls; a missing answer writes its
request file and the item HOLDs). `--answers-model` sets the model name recorded.

## Keys and peer keys

`aegis fleet key add <signer> <file> [--ed25519 HEX]` records a signer's exported ML-DSA-65 public key (1,952 bytes)
with the Ed25519 key it belongs to. `aegis fleet peer-keys <verifier> [--out FILE]` generates that verifier's
`{"<ed25519 hex>": "<ml-dsa hex>"}` file from every signer it trusts. The JSON goes to stdout (to `FILE` with
`--out`) and the `peer_keys_sha3 <hex>` line always goes to stderr. After deploying it,
`aegis fleet confirm <verifier> <mode> --peer-keys <sha3>` records it. Peer keys count only when confirmed
deployed with the *current* hash: a new edge, key or rotation makes them stale until reconfirmed.

A service that receives an injected Ed25519 key cannot export its ML-DSA key until its caller persists and passes
the ML-DSA keypair; the planner shows `key not collected`.

## Worked walkthrough

The fleet: `token-issuer` (signer, `max_signature_lifetime = "1h"`, `self_verifies = false`, with `mode_config`),
`orders-api` (verifier, declared), `ledger-api` (verifier, **not declared**), `audit-go` (Go verifier, declared,
manual). This is `tests/test_fleet_e2e.py`.

1. `aegis fleet init`, then `discover`. It suggests `ledger-api verifies token-issuer` (it finds the signer's key
   literal in that repo). The signer's `sign-hybrid` shows `open suggested edge ledger-api`. Run `edge accept
   ledger-api token-issuer`; the block clears, and a second `discover` does not suggest it again.
2. `next --execute`: one code PR per Python service (`aegis/<service>/pqc-staged`), none for `audit-go` (a
   checklist item). Run it again: no duplicate PRs.
3. Merge the code PRs, run `status` (records the merges), then `confirm <service> accept-both` for each, and
   `confirm audit-go accept-both --manual`. The signer's `sign-hybrid` now reads `key not collected` and
   `verifier orders-api peer keys not confirmed`.
4. `key add token-issuer issuer.mldsa`, then `next --execute` opens the peer-key PRs (a file under the fleet
   directory for `audit-go`). Merge and deploy them, then per verifier run `peer-keys <v>` to read the hash and
   `confirm <v> accept-both --peer-keys <sha3>`.
5. `plan` now shows `sign-hybrid` allowed. `next --execute` opens `aegis/token-issuer/pqc-mode-sign-hybrid`. Merge,
   deploy, `confirm token-issuer sign-hybrid`.
6. Each verifier's `hybrid-only` reads `signature lifetime of token-issuer not elapsed` until one hour after that
   confirmation. At exactly one hour it is allowed; `confirm orders-api hybrid-only`. The signer's own
   `hybrid-only` is open right away because it verifies nothing.
7. `aegis fleet verify --trust <genesis operator fp>` passes; changing any ledger byte makes it fail.

If instead you confirm `token-issuer sign-hybrid` early, it is recorded with `OUT OF ORDER`, `status` lists the
violations first, and every dependant `hybrid-only` is blocked with `violation at token-issuer` even after the
lifetime. Downgrade with `confirm token-issuer accept-both` and the violations clear.

## Limits

- Runtime telemetry, auto-merge, rollback triggers, canary rollout, and X25519 key-exchange migration are out of
  scope. Aegis never asks a service what mode it runs.
- Python only for code pull requests; other languages are manual nodes you confirm yourself.
- One fleet directory at a time; no concurrent writes across machines.
- Ledger rollback and replacement are detected per machine only (see above). The operator passphrase must stay with
  a person.
- Fleet commands that are operator-only (`init`, `trust update`, `repin`, `ack-graph`, `edge`, `key add`, `confirm`,
  `override`) need an interactive terminal and are deliberately absent from MCP.

## MCP

Four tools (status, plan, discover, next) and no operator tools; `next` is a dry run unless the server runs with
`--fleet-execute`; `--manifest` and `--fleet-dir` are confined to the workspace. See [MCP.md](MCP.md#fleet).
