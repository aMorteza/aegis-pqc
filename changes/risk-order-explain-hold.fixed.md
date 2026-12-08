- Migration plans now run in quantum-risk order: long-lived trust-now-forge-later first, then harvest-now-decrypt-later,
  then other TNFL. Previously the priority label was sorted as text, which put HNDL ahead of long-lived TNFL. The
  dashboard uses the same ranking.
- `aegis_explain_hold` classifies every HOLD the engine produces by the reason that opens the verdict. Precondition
  HOLDs ("precondition failed") were reported as "other". So were workspace, context-size, rollout-shape,
  wire-contract, re-scan, no-mutant, internal and model-error HOLDs. A test now checks every HOLD string in the engine
  against the table.
