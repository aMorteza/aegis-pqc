# Aegis-PQC pipeline spec

## Pipeline
1. **Ingest:** walk the repository and detect languages (Rust, Go, Python, TS/JS, Java, C/C++, C#, Ruby).
2. **Scan:** regex rules (`aegis/rules.py`) plus a Python AST pass (`aegis/ast_scan.py`).
   Each finding carries an HNDL flag (confidentiality) and a TNFL flag with horizon (authenticity).
3. **Map:** group findings by module and rank blast radius; `aegis map` builds a Python call graph.
4. **Plan:** a replacement per algorithm from the standards registry (`aegis/standards.py`), hybrid first,
   ordered TNFL long-lived re-anchors, then HNDL key exchange, then signatures.
5. **Refactor:** a pattern family rewrites the crypto layer behind the existing public API
   (today: `PY-ED25519-001`, `PY-X25519-001`, `GO-ED25519-001`, `RS-ED25519-001`).
6. **Verify:** differential tests against the original implementation, plus a seeded fuzz harness (`aegis fuzz`).
7. **Mutation gate:** inject downgrade, slice and accept-all mutants; the generated tests must kill 100%.
8. **Attest:** sign an attestation bundle (see [ATTESTATION-FORMAT.md](ATTESTATION-FORMAT.md)).

## Non-goals
No new primitives, no custody, no compliance-certification claims.
Aegis provides remediation and verifiable evidence, not audit opinions.
