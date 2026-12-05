- Bundle format 1.3 adds a signed `rollout` record. Every remediation bundle is 1.3, staged or cutover (Go and Rust
  items are always cutover); inventory-only bundles are unchanged, and 1.0 to 1.2 still verify. The Rust verifier
  (aegis-attest) does not accept 1.3 yet.
- The default pilot scope is now `pilot-v3` (the Ed25519 policy gains `"rollout": "staged"`, so its policy hash and the
  scope hash changed); `pilot-v2` stays loadable. The default qualification scope is now v2 (Ed25519 staged, X25519
  cutover); v1 stays loadable for replaying old answer books.
- The 2026-12-03 qualification baseline (Claude Opus 5.5, 13/14) predates staged rollout and is superseded until
  `aegis qualify` is rerun on the 15 fixtures. Under qualification scope v1 a cutover SHIP of `wrapper` now fails the
  staged acceptance tests.
- `examples/verify/` was regenerated: the demo signer fingerprint changed (see `examples/verify/trusted-signer.txt`),
  and the good example is a cutover 1.3 bundle.
