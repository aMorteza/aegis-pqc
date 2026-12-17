## pqc-netgate determinism gate — profile `satcom_geo` — candidate `pqc_kem_bootstrap_mac` **HOLD**

Policy: `{"max_jitter_ms": 50, "max_p99_latency_ms": 380, "max_wire_frames_per_msg": 1, "min_delivery_ratio": 0.98, "state_order_preserved": true}`

| Metric | classical_ed25519 | naive_hybrid_mldsa65 | pqc_kem_bootstrap_mac |
|---|---|---|---|
| Verdict | **HOLD** | **HOLD** | **HOLD** |
| Failure codes | JITTER_BUDGET_BREACHED | JITTER_BUDGET_BREACHED, MTU_FRAGMENTATION | JITTER_BUDGET_BREACHED |
| Auth bytes / msg | 64 | 3373 | 16 |
| UDP payload B | 132 | 3441 | 84 |
| Wire frames / msg (max) | 1 | 3 | 1 |
| Wire bytes / msg (mean) | 174.0 | 3551.0 | 126.0 |
| Delivery ratio | 1.0000 | 1.0000 | 1.0000 |
| One-way p50 ms | 307.39 | 591.00 | 305.45 |
| One-way p99 ms | 917.48 | 1036.11 | 1109.89 |
| Jitter (p99-p50) ms | 610.09 | 445.10 | 804.44 |
| RTT p99 ms | 635.03 | 983.51 | 633.19 |
| Sign/MAC p99 us | 240.5 | 29541.7 | 84.0 |
| Verify p99 us | 606.0 | 1150.6 | 103.7 |
| State order preserved | yes | yes | yes |
| Handshake bytes (one-time) | n/a | n/a | 9098 |
| Handshake ms (one-time) | n/a | n/a | 800.50 |
| Rekeys | 0 | 0 | 0 |
| Rekey ms p50 | n/a | n/a | n/a |
| First message ms | 917.48 | 1036.11 | 1109.89 |
