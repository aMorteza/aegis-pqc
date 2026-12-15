- Key-agreement detection no longer turns an Ed25519 or ECDSA-curve key into key agreement just because the same file
  also does X25519/X448 (`.exchange(...)`): that ECDH is X25519's, so the key keeps its signature (TNFL) finding.
