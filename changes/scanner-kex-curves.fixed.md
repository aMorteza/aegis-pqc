- The scanner no longer reports Ed25519 or secp256k1/P-256 code that only does key agreement (ECIES-style ECDH) as a
  signature. Those findings are now harvest-now-decrypt-later exposures with an ML-KEM-768 hybrid replacement
  (`Ed25519/ECDH`, `ECDSA/ECDH`), instead of trust-now-forge-later with an ML-DSA plan. Files that sign keep the
  signature classification; files with neither signal follow how the repository uses that curve.
