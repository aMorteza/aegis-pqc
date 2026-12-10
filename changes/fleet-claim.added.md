- `aegis_fleet_claim` (MCP): an external agent claims the next fleet service, runs the usual closed loop on the
  returned checkout, and Aegis records each final result in the signed fleet ledger itself (new writer kinds `claim`,
  `item_result`, `code_shipped`). Local mode: no pushes, no pull requests, no Aegis model calls. The agent has no way
  to write a ledger entry. Claims expire after `--claim-ttl` (default 4 hours); attempt budgets are per claim.
  `aegis fleet status` and `aegis_fleet_status` show open claims, per-item results and locally shipped services.
