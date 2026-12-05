- Staged wire-compatibility rollout for Python `ED25519 -> HYBRID-ED25519-MLDSA65` patches (the default;
  `aegis remediate --rollout staged|cutover`, and `aegis mcp --rollout` as a server setting). A patch routes
  signing and verifying through a vendored helper, `aegis_pqc_rollout.py`, that Aegis copies in byte for byte and the
  patch guard refuses to change. `AEGIS_PQC_SIGNATURE_MODE` selects `classical`, `accept-both` (default),
  `sign-hybrid` or `hybrid-only` per process, so a patch deploys to any service in any order and reaching full hybrid
  protection takes configuration only, except that a service which loads a persisted Ed25519 key must be changed to
  pass its persisted ML-DSA-65 keypair (`ml_keypair=`) before publishing keys; otherwise `pqc_public_key_bytes()` and
  signing in a hybrid mode raise `ValueError`. Verify-only services get the signer's ML-DSA key from `AEGIS_PQC_PEER_KEYS` or
  a constructor argument. At the default mode a SHIP gives no PQC protection yet, and the run, bundle and PR say so.
  A new shape check HOLDs with `rollout shape: ...`, and the gate adds `pin-mode` (four mutants per `mode()` site) and
  `drop-pqc-sign` mutants. See docs/INFERENCE.md, "Staged rollout".
- `tools/aegis-verify.py --require-rollout staged|cutover|any` checks the signed rollout record.
- New qualification fixture `staged_services` (a signer and a separate verifier service); the set is now 15.
