## pqc-netgate determinism gate — profile `satcom_geo` — candidate `pqc_kem_bootstrap_mac` **HOLD**

Policy: `{"max_jitter_ms": 50, "max_p99_latency_ms": 380, "max_wire_frames_per_msg": 1, "min_delivery_ratio": 0.98, "state_order_preserved": true}`

| Metric | classical_ed25519 | naive_hybrid_mldsa65 | pqc_kem_bootstrap_mac |
|---|---|---|---|
| Verdict | **SHIP** | **HOLD** | **HOLD** |
| Failure codes | - | DELIVERY_NON_DETERMINISTIC, JITTER_BUDGET_BREACHED, MTU_FRAGMENTATION | JITTER_BUDGET_BREACHED |
| Auth bytes / msg | 64 | 3373 | 16 |
| UDP payload B | 132 | 3441 | 84 |
| Wire frames / msg (max) | 1 | 3 | 1 |
| Wire bytes / msg (mean) | 174.0 | 3539.5 | 126.0 |
| Delivery ratio | 0.9850 | 0.9700 | 0.9850 |
| One-way p50 ms | 303.95 | 373.63 | 303.12 |
| One-way p99 ms | 313.24 | 390.93 | 982.60 |
| Jitter (p99-p50) ms | 9.28 | 17.30 | 679.48 |
| RTT p99 ms | 619.98 | 697.06 | 626.81 |
| Sign/MAC p99 us | 213.4 | 29914.8 | 81.2 |
| Verify p99 us | 516.0 | 1378.0 | 101.6 |
| State order preserved | yes | yes | yes |
| Handshake bytes (one-time) | n/a | n/a | 9098 |
| Handshake ms (one-time) | n/a | n/a | 788.17 |
| Rekeys | 0 | 0 | 3 |
| Rekey ms p50 | n/a | n/a | 773.32 |
| First message ms | 294.57 | 362.20 | 297.81 |
