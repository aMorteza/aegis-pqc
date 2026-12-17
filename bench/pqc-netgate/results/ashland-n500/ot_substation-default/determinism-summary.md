## pqc-netgate determinism gate — profile `ot_substation` — candidate `pqc_kem_bootstrap_mac` **SHIP**

Policy: `{"max_jitter_ms": 1.8, "max_p99_latency_ms": 5, "max_wire_frames_per_msg": 1, "min_delivery_ratio": 0.996, "state_order_preserved": true}`

| Metric | classical_ed25519 | naive_hybrid_mldsa65 | pqc_kem_bootstrap_mac |
|---|---|---|---|
| Verdict | **SHIP** | **HOLD** | **SHIP** |
| Failure codes | - | DELIVERY_NON_DETERMINISTIC, JITTER_BUDGET_BREACHED, MTU_FRAGMENTATION | - |
| Auth bytes / msg | 64 | 3373 | 16 |
| UDP payload B | 132 | 3441 | 84 |
| Wire frames / msg (max) | 1 | 3 | 1 |
| Wire bytes / msg (mean) | 174.0 | 3551.0 | 126.0 |
| Delivery ratio | 1.0000 | 0.9940 | 1.0000 |
| One-way p50 ms | 1.69 | 15.89 | 1.38 |
| One-way p99 ms | 2.10 | 21.83 | 1.67 |
| Jitter (p99-p50) ms | 0.41 | 5.94 | 0.29 |
| RTT p99 ms | 3.44 | 36.94 | 3.13 |
| Sign/MAC p99 us | 245.8 | 17085.4 | 159.7 |
| Verify p99 us | 398.3 | 1260.8 | 89.8 |
| State order preserved | yes | yes | yes |
| Handshake bytes (one-time) | n/a | n/a | 9098 |
| Handshake ms (one-time) | n/a | n/a | 40.12 |
