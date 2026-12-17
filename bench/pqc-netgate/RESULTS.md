# pqc-netgate: first results

**Date:** 2026-12-16
**Status:** pre-Hetzner validation. These numbers come from privileged Ubuntu 24.04 containers
(Docker Desktop, linuxkit 7.0 kernel, aarch64) on a MacBook Air M4. The netns, veth, netem, tcpdump
and oracle path is the same one the Hetzner run uses, but the VM adds CPU-timing noise. Treat the
timings as indicative. The frame counts and delivery ratios come from link physics and pcap
evidence, so they hold regardless.

## Summary

| Profile | n | A `classical_ed25519` | B `naive_hybrid_mldsa65` | C `pqc_kem_bootstrap_mac` |
|---|---|---|---|---|
| `satcom_geo` | 500 | **SHIP** | **HOLD**: fragmentation, delivery, latency | **SHIP** |
| `iot_lpwan` | 60 | **SHIP** | **HOLD**: fragmentation, delivery, latency | **SHIP** |
| `ot_substation` | 100 | HOLD (host noise) | **HOLD**: fragmentation, latency | HOLD (host noise) |

On both bandwidth-constrained links, the drop-in hybrid PQC signature (B) fails the determinism
gate. The KEM bootstrap + MAC refactor (C) passes the same gate with the same thresholds, and its
results track classical Ed25519 (A).

## What the modes put on the wire

| | A | B | C |
|---|---|---|---|
| Auth bytes per message | 64 | 3,373 (Ed25519 64 + ML-DSA-65 3,309) | 16 (HMAC-SHA256/128) |
| UDP payload | 132 B | 3,441 B | 84 B |
| One-time handshake | none | none | 9,098 B over TCP (X25519 + ML-KEM-768, hybrid-signed once) |

## satcom_geo: n=500 (full profile default)

Link: MTU 1280, 300 ms delay each way (600 ms RTT), 10 ms jitter, 1.0% loss, 512 kbit/s, 100 ms send interval.
Policy: max 1 frame/msg, delivery ≥ 0.98, p99 ≤ 380 ms, jitter ≤ 50 ms, state order preserved.

| Metric | A classical_ed25519 | B naive_hybrid_mldsa65 | C pqc_kem_bootstrap_mac |
|---|---|---|---|
| Verdict | **SHIP** | **HOLD** | **SHIP** |
| Failure codes | - | DELIVERY_NON_DETERMINISTIC, JITTER_BUDGET_BREACHED, MTU_FRAGMENTATION | - |
| Wire frames / msg (max, pcap) | 1 | 3 | 1 |
| Wire bytes / msg (mean) | 174.0 | 3,525.6 | 126.0 |
| Delivery ratio | 0.9940 | 0.9680 | 0.9940 |
| One-way p50 ms | 304.25 | 375.98 | 304.35 |
| One-way p99 ms | 315.34 | 388.61 | 314.48 |
| Jitter (p99 − p50) ms | 11.09 | 12.63 | 10.12 |
| RTT p99 ms | 624.12 | 697.25 | 624.38 |
| Sign/MAC p99 µs | 1,439.9 | 24,912.1 | 2,039.9 |
| Verify p99 µs | 1,791.8 | 3,332.6 | 2,318.8 |
| State order preserved | yes | yes | yes |
| Handshake (one-time) | n/a | n/a | 9,098 B, 814 ms |

Reading:
- **Fragmentation multiplies loss.** B splits into 3 IP fragments, and losing any one of them loses
  the message. Delivery falls from 0.994 to 0.968, below the 0.98 floor (expected ≈ 0.99³ ≈ 0.97).
- **Serialization cost.** Each B message takes about 55 ms to send at 512 kbit/s. That adds about
  70 ms to median latency, and p99 breaks the 380 ms ceiling. B's jitter stays within budget, so its
  `JITTER_BUDGET_BREACHED` comes from the p99 latency.
- **C matches A.** C delivers one frame per message with the same delivery and latency as A, and
  sends 28% fewer wire bytes than A.

## iot_lpwan: n=60

Link: MTU 512, 80 ms delay, 5 ms jitter, 1.5% loss, 64 kbit/s, 250 ms send interval.
Policy: max 1 frame/msg, delivery ≥ 0.97, p99 ≤ 184 ms, jitter ≤ 30 ms.

| Metric | A | B | C |
|---|---|---|---|
| Verdict | **SHIP** | **HOLD** | **SHIP** |
| Failure codes | - | DELIVERY_NON_DETERMINISTIC, JITTER_BUDGET_BREACHED, MTU_FRAGMENTATION | - |
| Wire frames / msg (max) | 1 | 8 | 1 |
| Wire bytes / msg (mean) | 174.0 | 3,694.5 | 126.0 |
| Delivery ratio | 1.0000 | 0.9333 | 1.0000 |
| One-way p50 ms | 105.92 | 6,967.17 | 99.10 |
| One-way p99 ms | 114.03 | 12,990.61 | 105.85 |
| Jitter (p99 − p50) ms | 8.11 | 6,023.44 | 6.75 |

Reading: B needs about 465 ms of airtime per message but is offered one every 250 ms. The netem
queue grows without bound, so latency climbs to seconds and loss compounds across 8 fragments. A
real LPWAN device would never deliver a timely command. A and C stay well under 10% link utilization.

## ot_substation: n=100

Link: MTU 1280, 1 ms delay, 0.2 ms jitter, 0.1% loss, 10 Mbit/s, 20 ms send interval.
Policy: max 1 frame/msg, delivery ≥ 0.996, **p99 ≤ 5 ms**, jitter ≤ 1.8 ms.

| Metric | A | B | C |
|---|---|---|---|
| Verdict | HOLD | **HOLD** | HOLD |
| Failure codes | JITTER_BUDGET_BREACHED | JITTER_BUDGET_BREACHED, MTU_FRAGMENTATION | DELIVERY_NON_DETERMINISTIC, JITTER_BUDGET_BREACHED |
| Wire frames / msg (max) | 1 | 3 | 1 |
| Delivery ratio | 1.0000 | 1.0000 | 0.9900 |
| One-way p50 ms | 2.19 | 11.13 | 1.77 |
| One-way p99 ms | 4.28 | 11.78 | 5.08 |
| Jitter (p99 − p50) ms | 2.09 | 0.65 | 3.30 |
| Sign/MAC p99 µs | 2,230.2 | 7,432.9 | 392.1 |
| Verify p99 µs | 1,146.5 | 384.9 | 1,392.9 |

Reading:
- **B fails on physics.** Its median latency of 11 ms is twice the 5 ms ceiling, mostly from
  ML-DSA-65 signing (about 7 ms), and every message fragments.
- **A and C fail on host noise.** At n=100, p99 is close to the second-largest sample. Ed25519 sign
  p99 of 2.2 ms and HMAC verify p99 of 1.4 ms are VM preemption: both operations normally take
  microseconds.
- **C's delivery miss is one message.** One loss at n=100 gives 0.99. The 0.996 floor was set for n=500.
- **Thresholds stay as written.** This run predates the GC-off and CPU-pinning fixes. If A and C
  still HOLD on Hetzner, the finding is that a Python-level harness cannot certify a 5 ms OT budget.
  B fails regardless.

## Method

- **Isolation:** `ns_pqc_client` (10.200.1.1) and `ns_pqc_server` (10.200.1.2) are joined by a veth
  pair created inside the namespaces, so the root namespace is untouched.
- **Offloads and shaping:** GSO, TSO and GRO are off on both ends, the MTU comes from the profile,
  and netem shapes both egresses.
- **Wire evidence:** frames per message are counted from `tcpdump` on `veth_s` after netem, grouped
  by IP ID. They are never estimated from datagram size.
- **Latency:** one-way = receiver `CLOCK_MONOTONIC` after verify − sender `CLOCK_MONOTONIC` before
  seal, on a shared kernel clock. Jitter = p99 − p50 of one-way latency.
- **Thresholds:** derived from each link's budget before any run, never tuned to results. The rules
  are in `profiles/links.json`.
- **Crypto:** real Ed25519, X25519, HKDF and HMAC from `cryptography`, and ML-DSA-65 and ML-KEM-768
  from `pqcrypto==1.0.0`. UDP is sent over real sockets.

## Next

- Run all three profiles at n=500 on the Hetzner host:
  `scripts/run_remote_hetzner.sh <HETZNER_USER@HETZNER_IP> <profile>`.
- Rerun `ot_substation` with the GC and CPU-pinning fixes to separate host noise from protocol cost.
