## pqc-netgate determinism gate — profile `iot_lpwan` — candidate `pqc_kem_bootstrap_mac` **HOLD**

Policy: `{"max_jitter_ms": 30, "max_p99_latency_ms": 184, "max_wire_frames_per_msg": 1, "min_delivery_ratio": 0.97, "state_order_preserved": true}`

| Metric | classical_ed25519 | naive_hybrid_mldsa65 | pqc_kem_bootstrap_mac |
|---|---|---|---|
| Verdict | **HOLD** | **HOLD** | **HOLD** |
| Failure codes | JITTER_BUDGET_BREACHED | DELIVERY_NON_DETERMINISTIC, JITTER_BUDGET_BREACHED, MTU_FRAGMENTATION | DELIVERY_NON_DETERMINISTIC, JITTER_BUDGET_BREACHED |
| Auth bytes / msg | 64 | 3373 | 16 |
| UDP payload B | 132 | 3441 | 84 |
| Wire frames / msg (max) | 1 | 8 | 1 |
| Wire bytes / msg (mean) | 174.0 | 3690.0 | 126.0 |
| Delivery ratio | 1.0000 | 0.8500 | 0.9500 |
| One-way p50 ms | 102.56 | 2883.35 | 97.67 |
| One-way p99 ms | 315.73 | 4754.21 | 1632.60 |
| Jitter (p99-p50) ms | 213.17 | 1870.85 | 1534.92 |
| RTT p99 ms | 198.32 | 4837.67 | 298.95 |
| Sign/MAC p99 us | 147.6 | 16790.1 | 131.3 |
| Verify p99 us | 564.8 | 916.1 | 103.2 |
| State order preserved | yes | yes | yes |
| Handshake bytes (one-time) | n/a | n/a | 9098 |
| Handshake ms (one-time) | n/a | n/a | 1507.90 |
| Rekeys | 0 | 0 | 0 |
| Rekey ms p50 | n/a | n/a | n/a |
| First message ms | 315.73 | n/a | 1632.60 |
