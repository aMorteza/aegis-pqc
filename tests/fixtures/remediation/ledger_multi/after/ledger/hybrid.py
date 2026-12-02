"""Hybrid Ed25519 + ML-DSA-65 (FIPS 204) key and signature encoding for the ledger (migrated by Aegis-PQC).
Public key: Ed25519 public key (32) || ML-DSA-65 public key.
Signature:  SIG_HDR || Ed25519 signature (64) || ML-DSA-65 signature."""
SIG_HDR = b"LEDGER-HYB1"
ED_PK_LEN = 32
ED_SIG_LEN = 64
