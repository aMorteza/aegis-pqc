# Security Policy

Aegis-PQC produces signed evidence, so flaws in its trust model matter.

## Reporting a vulnerability

Please report vulnerabilities **privately** through
[GitHub private vulnerability reporting](https://github.com/exocognosis/aegis-pqc/security/advisories/new).
Do not open a public issue.

Include the affected version or commit, a description, and steps or a proof of concept.

This channel is monitored continuously by the maintainers with automated triage support. We aim to acknowledge every report within 24 hours, give a first severity assessment within 2 business days, and agree a disclosure timeline with you. If you do not hear back within 24 hours, please note that in a follow-up comment on the same private advisory rather than opening a public issue.

After a fix ships, we will credit reporters who want credit in the release notes and in the published advisory.

## In scope

- Forging or altering an attestation bundle or re-anchor record so that it verifies
- Signature, Merkle, canonicalization or key-pinning bypasses
- Key handling flaws (exposure, permissions, unintended regeneration)
- Weaknesses in generated hybrid code (signer, key-exchange combiner, length checks)
- Injection or code execution through the CLI or the GitHub Action

## Known limitations (not vulnerabilities)

- `pqcrypto` is not a CMVP-validated module.
- Re-anchor timestamps are self-asserted (signer clock).
- `aegis migrate` executes the target repository's own tests; run it only on trusted code or in a sandbox.

## Supported versions

Only the latest release receives security fixes while the project is pre-1.0.
