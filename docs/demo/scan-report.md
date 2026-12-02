# Aegis-PQC Migration Report

Repo: `examples/vuln-sample`  |  Files scanned: 2  |  Lines: 23
**Findings: 16**  |  Harvest-now-decrypt-later exposures: **9**  |  Trust-now-forge-later exposures: **12** (long-lived: **2**)

NIST IR 8547 (final): quantum-vulnerable public-key crypto deprecated after 2030, disallowed after 2035.
Standards coverage: FIPS 203 ML-KEM (key establishment) | FIPS 204 ML-DSA (signatures) | FIPS 205 SLH-DSA (hash-based long-lived signatures)

## By algorithm
- ECDSA/ECDH: 4
- Ed25519: 2
- JWT RS256/ES256: 2
- RSA: 2
- SHA-1/MD5: 1
- TLS stack reference: 1
- X.509 / ASN.1: 2
- X25519/ECDH: 2

## Migration plan
- [P0 - HNDL] X25519/ECDH x2 -> Hybrid X25519 + ML-KEM-768
- [P0 - HNDL] TLS stack reference x1 -> TLS 1.3 with hybrid ML-KEM key exchange
- [P0 - HNDL + TNFL] ECDSA/ECDH x4 -> ML-DSA-65 / ML-KEM-768 hybrid
  - TNFL: Hybrid-sign new artifacts; inventory what already-signed evidence must still verify after 2035 and re-anchor that subset.
- [P0 - HNDL + TNFL] RSA x2 -> ML-DSA-65 (sign) / ML-KEM-768 (enc)
  - TNFL: Hybrid-sign new artifacts; inventory what already-signed evidence must still verify after 2035 and re-anchor that subset.
- [P0 - TNFL-long-lived] X.509 / ASN.1 x2 -> Hybrid X.509: ML-DSA-65 end-entity (FIPS 204), SLH-DSA root/offline CA (FIPS 205)
  - TNFL: RE-ANCHOR NOW: countersign the existing long-lived evidence NOW with ML-DSA-65 (FIPS 204) plus an SLH-DSA anchor (FIPS 205, hash-based, for the longest-lived records) while the classical signature is still unforgeable, so its provenance survives the day the classical scheme falls. Hybrid-sign all new evidence. Waiting is the loss: after CRQC, nobody can tell the original from a forgery.
- [P1] Ed25519 x2 -> ML-DSA-65 (hybrid Ed25519+ML-DSA during transition)
  - TNFL: Hybrid-sign new artifacts; inventory what already-signed evidence must still verify after 2035 and re-anchor that subset.
- [P1] JWT RS256/ES256 x2 -> Hybrid ML-DSA JWT (alg migration plan required)
  - TNFL: Hybrid-sign new artifacts; inventory what already-signed evidence must still verify after 2035 and re-anchor that subset.
- [P1] SHA-1/MD5 x1 -> SHA-256/SHA3-256 (hashes are Grover-weakened, not Shor-broken)

## Attestation bundle (inventory only: a scan executes no migration and no mutation gate)
Merkle root: `cf6771290a26209b278249902d11e06910c227d41cc47d85938929037222c71b`  |  Verdict: **INVENTORY-ONLY - no migration executed, nothing to ship**  |  Signature: UNSIGNED - no signing key, run `python -m aegis keygen`
