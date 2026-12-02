# Security Policy

Aegis-PQC produces signed evidence, so flaws in its trust model matter.

## Reporting a vulnerability

Please report vulnerabilities **privately** through
[GitHub private vulnerability reporting](https://github.com/exocognosis/aegis-pqc/security/advisories/new).
Do not open a public issue.

Include the affected version or commit, a description, and steps or a proof of concept.
We aim to acknowledge reports within 5 business days and to agree a disclosure timeline with you.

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
