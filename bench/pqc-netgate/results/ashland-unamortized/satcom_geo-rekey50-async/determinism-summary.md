## pqc-netgate determinism gate — profile `satcom_geo` — candidate `pqc_kem_bootstrap_mac` **SHIP**

Policy: `{"max_jitter_ms": 50, "max_p99_latency_ms": 380, "max_wire_frames_per_msg": 1, "min_delivery_ratio": 0.98, "state_order_preserved": true}`

| Metric | classical_ed25519 | naive_hybrid_mldsa65 | pqc_kem_bootstrap_mac |
|---|---|---|---|
| Verdict | **SHIP** | **HOLD** | **SHIP** |
| Failure codes | - | DELIVERY_NON_DETERMINISTIC, JITTER_BUDGET_BREACHED, MTU_FRAGMENTATION | - |
| Auth bytes / msg | 64 | 3373 | 16 |
| UDP payload B | 132 | 3441 | 84 |
| Wire frames / msg (max) | 1 | 3 | 1 |
| Wire bytes / msg (mean) | 174.0 | 3529.9 | 126.0 |
| Delivery ratio | 0.9900 | 0.9750 | 0.9800 |
| One-way p50 ms | 302.34 | 370.68 | 302.57 |
| One-way p99 ms | 313.29 | 383.60 | 312.30 |
| Jitter (p99-p50) ms | 10.95 | 12.91 | 9.73 |
| RTT p99 ms | 622.06 | 688.74 | 625.02 |
| Sign/MAC p99 us | 224.6 | 18199.2 | 96.6 |
| Verify p99 us | 388.7 | 1067.2 | 128.4 |
| State order preserved | yes | yes | yes |
| Handshake bytes (one-time) | n/a | n/a | 9098 |
| Handshake ms (one-time) | n/a | n/a | 797.30 |
| Rekeys | 0 | 0 | 3 |
| Rekey ms p50 | n/a | n/a | 786.19 |
| First message ms | 297.28 | 365.66 | 309.06 |
