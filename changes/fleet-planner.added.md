- `aegis fleet`: cross-repository rollout planner. A manifest (`aegis-fleet.toml`) plus confirmed trust edges give a
  deterministic, per-signer order for `accept-both`, `sign-hybrid` and `hybrid-only`, with stable blocked reasons,
  violations from current state, and a signature-lifetime wait. State lives in a hash-chained, signed ledger;
  operator-only facts (confirmations, edges, keys, overrides) need a passphrase-sealed operator key
  (`aegis keygen operator`) read only at an interactive prompt. `aegis fleet next` is a dry run by default;
  `--execute` opens code, config and peer-key pull requests with the operator's own `gh` login (the only place Aegis
  pushes). Four MCP tools (`aegis_fleet_status|plan|discover|next`, no operator tools; execution only with the
  server flag `--fleet-execute`). See docs/FLEET.md.
