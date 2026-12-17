## pqc-netgate determinism gate — profile `iot_lpwan` — candidate `pqc_kem_bootstrap_mac` **HOLD**

Policy: `{"max_jitter_ms": 30, "max_p99_latency_ms": 184, "max_wire_frames_per_msg": 1, "min_delivery_ratio": 0.97, "state_order_preserved": true}`

| Metric | classical_ed25519 | naive_hybrid_mldsa65 | pqc_kem_bootstrap_mac |
|---|---|---|---|
| Verdict | **SHIP** | **HOLD** | **HOLD** |
| Failure codes | - | DELIVERY_NON_DETERMINISTIC, JITTER_BUDGET_BREACHED, MTU_FRAGMENTATION | JITTER_BUDGET_BREACHED |
| Auth bytes / msg | 64 | 3373 | 16 |
| UDP payload B | 132 | 3441 | 84 |
| Wire frames / msg (max) | 1 | 8 | 1 |
| Wire bytes / msg (mean) | 174.0 | 3665.8 | 126.0 |
| Delivery ratio | 0.9900 | 0.8600 | 0.9800 |
| One-way p50 ms | 102.15 | 10838.69 | 95.54 |
| One-way p99 ms | 107.72 | 20922.98 | 524.25 |
| Jitter (p99-p50) ms | 5.57 | 10084.28 | 428.71 |
| RTT p99 ms | 196.78 | 21272.47 | 1258.06 |
| Sign/MAC p99 us | 205.9 | 26597.3 | 110.3 |
| Verify p99 us | 658.2 | 1239.5 | 164.5 |
| State order preserved | yes | yes | yes |
| Handshake bytes (one-time) | n/a | n/a | 9098 |
| Handshake ms (one-time) | n/a | n/a | 1500.37 |
| Rekeys | 0 | 0 | 3 |
| Rekey ms p50 | n/a | n/a | 1501.69 |
| First message ms | 99.45 | n/a | 91.58 |
