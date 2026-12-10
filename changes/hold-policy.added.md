- Every HOLD now says what an agent may do next: `retry` (revise and resubmit within budget), `change` (change
  approach, then start again) or `stop` (escalate to a human). `aegis_explain_hold`, `escalations.jsonl` and
  `aegis_qualify_patch` carry the `action` and `next_step`. Unknown reasons are `stop`.
- A repository whose `requires-python` excludes the sandbox interpreter HOLDs before pip runs, with both versions in
  the reason. Previously pip failed later with a misleading hash-mismatch error.
- `aegis sandbox build --python 3.13` builds the same sandbox on a digest-pinned Python 3.13 base.
