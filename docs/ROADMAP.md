# Roadmap

Aegis-PQC is alpha. This is the public plan, roughly in order.

## Now: trust model (v0.9) ✅
Whole-bundle signatures, pinned verifiers, RFC 6962 Merkle trees, bound
re-anchors, explicit key management, CI and packaging.

## Next: a scanner you can trust
- [ ] tree-sitter parsing for Python, Go, Rust, Java, JS/TS and C/C++
- [ ] dependency and config scanning (`go.mod`, `Cargo.toml`, `package.json`, PEM, TLS configs)
- [ ] SARIF output for GitHub code scanning; baselines and suppressions
- [ ] published precision/recall on a labelled corpus of real repositories

## Then: general remediation
- [ ] patches generated from detected call sites, not fixed templates
- [ ] mutants generated per patch from the diff
- [x] sandboxed test execution (no network, resource limits), with a separate dependency-resolve phase (Python)
- [ ] wire-compatibility strategies: negotiation and dual-accept windows

## Open attestation standard
- [ ] publish the [attestation format](ATTESTATION-FORMAT.md) as a standalone spec with a Rust verifier
      (`aegis-verify`, pure-Rust ML-DSA-65, zero network calls) and a branch-protection GitHub Action
- [ ] verifier policy flags (e.g. minimum mutation score, require zero remaining classical primitives)
- [ ] subject binding: repository, base and head commit SHAs, migration policy
- [ ] richer evidence leaves: before/after CBOM diff, fuzz corpus hash and divergence count, cross-language verifier run

## Crypto assurance
- [ ] DSSE / in-toto attestation envelope
- [ ] RFC 3161 or transparency-log timestamps for re-anchors
- [ ] IETF composite-signature and hybrid-KEM drafts as they stabilize
- [ ] validated-module backend option (AWS-LC / OpenSSL 3.5 FIPS provider)
- [ ] independent cryptographic review

## Release engineering
- [ ] PyPI package and signed releases (Sigstore)
- [ ] SBOM for Aegis itself, reproducible container builds

Ideas and priorities are open for discussion in
[GitHub Discussions](https://github.com/exocognosis/aegis-pqc/discussions).
