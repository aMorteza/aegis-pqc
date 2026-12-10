- `aegis preflight <repo>` and the MCP tool `aegis_preflight`: the checks a run makes before any model call (bundle
  signer, eligibility, dependency resolution with the sandbox Python check, baseline tests; MCP adds uncommitted
  changes), with no model call and no attempt used. Each item is `READY` or a HOLD with its `action` and `next_step`.
  `run()` and preflight share one code path, so they cannot disagree.
- The agent loop follows the HOLD action table inside a run: late-check and surviving-mutant retries carry the table's
  `next_step`, and a broken native tool protocol (`invalid_output`, or an adapter with no tool calling) switches to JSON tool mode once,
  recorded in the signed run record. No gate, budget or sandbox setting changed.
