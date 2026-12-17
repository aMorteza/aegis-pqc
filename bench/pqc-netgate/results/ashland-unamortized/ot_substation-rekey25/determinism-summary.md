## pqc-netgate determinism gate — profile `ot_substation` — candidate `pqc_kem_bootstrap_mac` **HOLD**

Policy: `{"max_jitter_ms": 1.8, "max_p99_latency_ms": 5, "max_wire_frames_per_msg": 1, "min_delivery_ratio": 0.996, "state_order_preserved": true}`

| Metric | classical_ed25519 | naive_hybrid_mldsa65 | pqc_kem_bootstrap_mac |
|---|---|---|---|
| Verdict | **SHIP** | **HOLD** | **HOLD** |
| Failure codes | - | JITTER_BUDGET_BREACHED, MTU_FRAGMENTATION | JITTER_BUDGET_BREACHED |
| Auth bytes / msg | 64 | 3373 | 16 |
| UDP payload B | 132 | 3441 | 84 |
| Wire frames / msg (max) | 1 | 3 | 1 |
| Wire bytes / msg (mean) | 174.0 | 3551.0 | 126.0 |
| Delivery ratio | 1.0000 | 1.0000 | 1.0000 |
| One-way p50 ms | 1.71 | 15.92 | 1.52 |
| One-way p99 ms | 2.20 | 22.59 | 24.87 |
| Jitter (p99-p50) ms | 0.49 | 6.66 | 23.35 |
| RTT p99 ms | 3.32 | 36.55 | 17.48 |
| Sign/MAC p99 us | 227.6 | 17509.4 | 92.8 |
| Verify p99 us | 437.3 | 799.5 | 89.4 |
| State order preserved | yes | yes | yes |
| Handshake bytes (one-time) | n/a | n/a | 9098 |
| Handshake ms (one-time) | n/a | n/a | 42.37 |
| Rekeys | 0 | 0 | 7 |
| Rekey ms p50 | n/a | n/a | 41.39 |
| First message ms | 2.03 | 16.41 | 1.28 |
