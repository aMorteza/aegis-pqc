## pqc-netgate determinism gate — profile `satcom_geo` — candidate `pqc_kem_bootstrap_mac` **SHIP**

Policy: `{"max_jitter_ms": 50, "max_p99_latency_ms": 380, "max_wire_frames_per_msg": 1, "min_delivery_ratio": 0.98, "state_order_preserved": true}`

| Metric | classical_ed25519 | naive_hybrid_mldsa65 | pqc_kem_bootstrap_mac |
|---|---|---|---|
| Verdict | **SHIP** | **HOLD** | **SHIP** |
| Failure codes | - | DELIVERY_NON_DETERMINISTIC, JITTER_BUDGET_BREACHED, MTU_FRAGMENTATION | - |
| Auth bytes / msg | 64 | 3373 | 16 |
| UDP payload B | 132 | 3441 | 84 |
| Wire frames / msg (max) | 1 | 3 | 1 |
| Wire bytes / msg (mean) | 174.0 | 3521.2 | 126.0 |
| Delivery ratio | 0.9820 | 0.9700 | 0.9900 |
| One-way p50 ms | 303.09 | 370.47 | 302.48 |
| One-way p99 ms | 313.27 | 384.99 | 311.99 |
| Jitter (p99-p50) ms | 10.18 | 14.52 | 9.52 |
| RTT p99 ms | 621.54 | 690.92 | 619.77 |
| Sign/MAC p99 us | 264.7 | 28408.2 | 161.1 |
| Verify p99 us | 504.7 | 1066.8 | 129.9 |
| State order preserved | yes | yes | yes |
| Handshake bytes (one-time) | n/a | n/a | 9098 |
| Handshake ms (one-time) | n/a | n/a | 785.40 |
