# pqc-netgate comparison — `ashland-n500`

Host: `Linux-6.8.0-52-generic-x86_64-with-glibc2.39` (x86_64, 3 CPUs), Python 3.12.3, pqcrypto 1.0.0, cryptography 51.0.1.
Thresholds: `profiles/links.json`, unchanged.

## SHIP / HOLD

| Run | Runtime | classical_ed25519 | naive_hybrid_mldsa65 | pqc_kem_bootstrap_mac | Candidate gate |
|---|---|---|---|---|---|
| `iot_lpwan-default` | default | **SHIP** | **HOLD** (DELIVERY_NON_DETERMINISTIC, JITTER_BUDGET_BREACHED, MTU_FRAGMENTATION) | **SHIP** | **SHIP** |
| `ot_substation-default` | default | **SHIP** | **HOLD** (DELIVERY_NON_DETERMINISTIC, JITTER_BUDGET_BREACHED, MTU_FRAGMENTATION) | **SHIP** | **SHIP** |
| `ot_substation-gc-pinned` | gc off + pinned | **SHIP** | **HOLD** (JITTER_BUDGET_BREACHED, MTU_FRAGMENTATION) | **SHIP** | **SHIP** |
| `satcom_geo-default` | default | **SHIP** | **HOLD** (DELIVERY_NON_DETERMINISTIC, JITTER_BUDGET_BREACHED, MTU_FRAGMENTATION) | **SHIP** | **SHIP** |

## Failure diagnostics

Classification rules (fixed before the runs; labels only, verdicts are untouched):
- `MTU_FRAGMENTATION` -> physics: link/protocol (payload exceeds one link MTU).
- `DELIVERY_NON_DETERMINISTIC` -> physics: link/protocol: fragment-loss amplification when frames/msg > 1, otherwise link loss.
- `JITTER_BUDGET_BREACHED`:
  - frames/msg > 1 -> physics: link/protocol (multi-fragment serialization/queueing);
  - p50 one-way latency already above the p99 ceiling -> physics: link/protocol (systematic per-message cost, e.g. signing time);
  - otherwise, sign or verify p99 >= 10x its p50, or sender wake-up lateness p99 > 1000 us -> runtime noise;
  - otherwise -> unresolved tail.
- `STATE_DRIFT` -> physics: link/protocol (reordering/replay at the protocol layer).
- `NO_WIRE_EVIDENCE` -> harness (dry run, no pcap).

| Run | Mode | Code | Metric | Observed | Limit | Class | Evidence |
|---|---|---|---|---|---|---|---|
| `iot_lpwan-default` | naive_hybrid_mldsa65 | MTU_FRAGMENTATION | max_wire_frames_per_msg | 8 | 1 | physics: link/protocol | 8 IP frames/msg |
| `iot_lpwan-default` | naive_hybrid_mldsa65 | DELIVERY_NON_DETERMINISTIC | delivery_ratio | 0.50 | 0.97 | physics: link/protocol | 251/500 lost; fragment-loss amplification (8 frames/msg) |
| `iot_lpwan-default` | naive_hybrid_mldsa65 | JITTER_BUDGET_BREACHED | p99_latency_ms | 61917.09 | 184 | physics: link/protocol | 8 frames/msg serialization + queueing |
| `iot_lpwan-default` | naive_hybrid_mldsa65 | JITTER_BUDGET_BREACHED | jitter_ms | 33250.27 | 30 | physics: link/protocol | 8 frames/msg serialization + queueing |
| `ot_substation-default` | naive_hybrid_mldsa65 | MTU_FRAGMENTATION | max_wire_frames_per_msg | 3 | 1 | physics: link/protocol | 3 IP frames/msg |
| `ot_substation-default` | naive_hybrid_mldsa65 | DELIVERY_NON_DETERMINISTIC | delivery_ratio | 0.99 | 1.00 | physics: link/protocol | 3/500 lost; fragment-loss amplification (3 frames/msg) |
| `ot_substation-default` | naive_hybrid_mldsa65 | JITTER_BUDGET_BREACHED | p99_latency_ms | 21.83 | 5 | physics: link/protocol | 3 frames/msg serialization + queueing |
| `ot_substation-default` | naive_hybrid_mldsa65 | JITTER_BUDGET_BREACHED | jitter_ms | 5.94 | 1.80 | physics: link/protocol | 3 frames/msg serialization + queueing |
| `ot_substation-gc-pinned` | naive_hybrid_mldsa65 | MTU_FRAGMENTATION | max_wire_frames_per_msg | 3 | 1 | physics: link/protocol | 3 IP frames/msg |
| `ot_substation-gc-pinned` | naive_hybrid_mldsa65 | JITTER_BUDGET_BREACHED | p99_latency_ms | 21.28 | 5 | physics: link/protocol | 3 frames/msg serialization + queueing |
| `ot_substation-gc-pinned` | naive_hybrid_mldsa65 | JITTER_BUDGET_BREACHED | jitter_ms | 5.44 | 1.80 | physics: link/protocol | 3 frames/msg serialization + queueing |
| `satcom_geo-default` | naive_hybrid_mldsa65 | MTU_FRAGMENTATION | max_wire_frames_per_msg | 3 | 1 | physics: link/protocol | 3 IP frames/msg |
| `satcom_geo-default` | naive_hybrid_mldsa65 | DELIVERY_NON_DETERMINISTIC | delivery_ratio | 0.97 | 0.98 | physics: link/protocol | 15/500 lost; fragment-loss amplification (3 frames/msg) |
| `satcom_geo-default` | naive_hybrid_mldsa65 | JITTER_BUDGET_BREACHED | p99_latency_ms | 384.99 | 380 | physics: link/protocol | 3 frames/msg serialization + queueing |

Totals: physics: link/protocol: 14

## ot_substation: default vs runtime-controlled

| Mode | Metric | `ot_substation-default` | `ot_substation-gc-pinned` |
|---|---|---|---|
| classical_ed25519 | Verdict | SHIP | SHIP |
| classical_ed25519 | Delivery | 1.0000 | 0.9960 |
| classical_ed25519 | One-way p50 ms | 1.69 | 1.61 |
| classical_ed25519 | One-way p99 ms | 2.10 | 2.03 |
| classical_ed25519 | Jitter ms | 0.41 | 0.41 |
| classical_ed25519 | Sign p50 / p99 us | 131.2 / 245.8 | 118.4 / 183.3 |
| classical_ed25519 | Verify p50 / p99 us | 214.8 / 398.3 | 197.5 / 382.1 |
| classical_ed25519 | Wake-up late p99 us | 218.6 | 444.9 |
| naive_hybrid_mldsa65 | Verdict | HOLD | HOLD |
| naive_hybrid_mldsa65 | Delivery | 0.9940 | 0.9980 |
| naive_hybrid_mldsa65 | One-way p50 ms | 15.89 | 15.84 |
| naive_hybrid_mldsa65 | One-way p99 ms | 21.83 | 21.28 |
| naive_hybrid_mldsa65 | Jitter ms | 5.94 | 5.44 |
| naive_hybrid_mldsa65 | Sign p50 / p99 us | 11181.8 / 17085.4 | 11229.5 / 16588.3 |
| naive_hybrid_mldsa65 | Verify p50 / p99 us | 544.8 / 1260.8 | 562.7 / 853.5 |
| naive_hybrid_mldsa65 | Wake-up late p99 us | 137.3 | 128.8 |
| pqc_kem_bootstrap_mac | Verdict | SHIP | SHIP |
| pqc_kem_bootstrap_mac | Delivery | 1.0000 | 1.0000 |
| pqc_kem_bootstrap_mac | One-way p50 ms | 1.38 | 1.38 |
| pqc_kem_bootstrap_mac | One-way p99 ms | 1.67 | 1.64 |
| pqc_kem_bootstrap_mac | Jitter ms | 0.29 | 0.26 |
| pqc_kem_bootstrap_mac | Sign p50 / p99 us | 54.8 / 159.7 | 64.9 / 107.7 |
| pqc_kem_bootstrap_mac | Verify p50 / p99 us | 45.4 / 89.8 | 46.2 / 101.8 |
| pqc_kem_bootstrap_mac | Wake-up late p99 us | 205.7 | 242.4 |
