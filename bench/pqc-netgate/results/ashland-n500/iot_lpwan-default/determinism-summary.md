## pqc-netgate determinism gate — profile `iot_lpwan` — candidate `pqc_kem_bootstrap_mac` **SHIP**

Policy: `{"max_jitter_ms": 30, "max_p99_latency_ms": 184, "max_wire_frames_per_msg": 1, "min_delivery_ratio": 0.97, "state_order_preserved": true}`

| Metric | classical_ed25519 | naive_hybrid_mldsa65 | pqc_kem_bootstrap_mac |
|---|---|---|---|
| Verdict | **SHIP** | **HOLD** | **SHIP** |
| Failure codes | - | DELIVERY_NON_DETERMINISTIC, JITTER_BUDGET_BREACHED, MTU_FRAGMENTATION | - |
| Auth bytes / msg | 64 | 3373 | 16 |
| UDP payload B | 132 | 3441 | 84 |
| Wire frames / msg (max) | 1 | 8 | 1 |
| Wire bytes / msg (mean) | 174.0 | 3005.9 | 126.0 |
| Delivery ratio | 0.9780 | 0.4980 | 0.9880 |
| One-way p50 ms | 102.16 | 28666.82 | 96.48 |
| One-way p99 ms | 107.22 | 61917.09 | 101.02 |
| Jitter (p99-p50) ms | 5.06 | 33250.27 | 4.54 |
| RTT p99 ms | 197.70 | 62518.50 | 192.57 |
| Sign/MAC p99 us | 224.9 | 27890.3 | 124.7 |
| Verify p99 us | 485.6 | 1025.0 | 122.2 |
| State order preserved | yes | yes | yes |
| Handshake bytes (one-time) | n/a | n/a | 9098 |
| Handshake ms (one-time) | n/a | n/a | 1575.90 |
