## pqc-netgate determinism gate — profile `iot_lpwan` — candidate `pqc_kem_bootstrap_mac` **HOLD**

Policy: `{"max_jitter_ms": 30, "max_p99_latency_ms": 184, "max_wire_frames_per_msg": 1, "min_delivery_ratio": 0.97, "state_order_preserved": true}`

| Metric | classical_ed25519 | naive_hybrid_mldsa65 | pqc_kem_bootstrap_mac |
|---|---|---|---|
| Verdict | **SHIP** | **HOLD** | **HOLD** |
| Failure codes | - | DELIVERY_NON_DETERMINISTIC, JITTER_BUDGET_BREACHED, MTU_FRAGMENTATION | JITTER_BUDGET_BREACHED |
| Auth bytes / msg | 64 | 3373 | 16 |
| UDP payload B | 132 | 3441 | 84 |
| Wire frames / msg (max) | 1 | 8 | 1 |
| Wire bytes / msg (mean) | 174.0 | 3675.7 | 126.0 |
| Delivery ratio | 0.9900 | 0.8700 | 0.9800 |
| One-way p50 ms | 102.24 | 10463.59 | 97.05 |
| One-way p99 ms | 107.44 | 21167.91 | 1362.38 |
| Jitter (p99-p50) ms | 5.19 | 10704.32 | 1265.33 |
| RTT p99 ms | 196.62 | 21251.45 | 275.53 |
| Sign/MAC p99 us | 172.0 | 26689.9 | 94.4 |
| Verify p99 us | 958.5 | 1250.4 | 128.1 |
| State order preserved | yes | yes | yes |
| Handshake bytes (one-time) | n/a | n/a | 9098 |
| Handshake ms (one-time) | n/a | n/a | 1504.06 |
| Rekeys | 0 | 0 | 3 |
| Rekey ms p50 | n/a | n/a | 1492.63 |
| First message ms | 101.93 | 557.35 | 96.50 |
