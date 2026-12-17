## pqc-netgate determinism gate — profile `ot_substation` — candidate `pqc_kem_bootstrap_mac` **HOLD**

Policy: `{"max_jitter_ms": 1.8, "max_p99_latency_ms": 5, "max_wire_frames_per_msg": 1, "min_delivery_ratio": 0.996, "state_order_preserved": true}`

| Metric | classical_ed25519 | naive_hybrid_mldsa65 | pqc_kem_bootstrap_mac |
|---|---|---|---|
| Verdict | **HOLD** | **HOLD** | **HOLD** |
| Failure codes | JITTER_BUDGET_BREACHED | JITTER_BUDGET_BREACHED, MTU_FRAGMENTATION | JITTER_BUDGET_BREACHED |
| Auth bytes / msg | 64 | 3373 | 16 |
| UDP payload B | 132 | 3441 | 84 |
| Wire frames / msg (max) | 1 | 3 | 1 |
| Wire bytes / msg (mean) | 174.0 | 3551.0 | 126.0 |
| Delivery ratio | 1.0000 | 1.0000 | 1.0000 |
| One-way p50 ms | 1.73 | 15.68 | 1.53 |
| One-way p99 ms | 5.72 | 54.33 | 49.19 |
| Jitter (p99-p50) ms | 3.99 | 38.65 | 47.67 |
| RTT p99 ms | 3.17 | 22.80 | 2.81 |
| Sign/MAC p99 us | 215.8 | 13606.2 | 85.5 |
| Verify p99 us | 461.0 | 921.4 | 85.7 |
| State order preserved | yes | yes | yes |
| Handshake bytes (one-time) | n/a | n/a | 9098 |
| Handshake ms (one-time) | n/a | n/a | 46.55 |
| Rekeys | 0 | 0 | 0 |
| Rekey ms p50 | n/a | n/a | n/a |
| First message ms | 5.72 | 54.33 | 49.19 |
