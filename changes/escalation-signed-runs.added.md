- Run records are signed. `remediation-run.json` now carries an ML-DSA-65 signature under its own domain
  (`AEGIS-RUN-v1`), so HOLD items are evidenced as well as SHIPs. `aegis verify-run` checks it. A bundle signature
  never verifies as a run record, and a run record never verifies as a bundle.
- Every HOLD is escalated to `escalations.jsonl` in the output directory, with its kind, what to do and the run
  record hash. `aegis remediate --escalate-issues OWNER/REPO` (opt-in) also opens one GitHub issue per work item and
  HOLD kind, without duplicates. `aegis_qualify_patch` returns the escalation for a HOLD.
- Live agent-loop runs save `agent-transcript.json` in the replay format, and the signed run record binds its hash.
  `--agent-transcript` replays it with no model calls.
