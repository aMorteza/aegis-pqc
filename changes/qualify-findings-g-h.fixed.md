- Python patches that call a name the pinned pqcrypto 1.0.0 modules do not define (for example
  `ml_dsa_65.generate_keypair()`) are now sent back as patch feedback in the patch phase, with the names the module
  does define. Before, under staged rollout at accept-both, such a patch passed the existing tests and the item
  HOLDed in the test phase, which cannot change the patch (qualification 2026-12-12, finding G).
- Staged `propose_tests` requests now include the rollout helper's source and the ML-DSA calls (for the run's security level and crypto provider), so tests for a
  verify-only item can build hybrid signatures without guessing the API (finding H). Cutover requests and all
  system prompts are unchanged.
