# Ashland n=500 validation & runtime-determinism pass

**Date:** 2026-12-17 (UTC)
**Host:** Hetzner CPX21, Ashland VA. 3 vCPU x86_64, Ubuntu 24.04.2,
kernel 6.8.0-52, Python 3.12.3, pqcrypto 1.0.0, cryptography 51.0.1.
**Thresholds:** `profiles/links.json`, unchanged. Each run: n=500, all three modes, wire frames counted
from tcpdump on `veth_s`. On the host, the unit tests (35 passed, 1 skipped) ran before every suite,
and both namespaces were gone after every run.

## SHIP / HOLD

| Profile | Runtime | A `classical_ed25519` | B `naive_hybrid_mldsa65` | C `pqc_kem_bootstrap_mac` |
|---|---|---|---|---|
| `satcom_geo` | default | **SHIP** | **HOLD**: MTU_FRAGMENTATION, DELIVERY_NON_DETERMINISTIC, JITTER_BUDGET_BREACHED | **SHIP** |
| `iot_lpwan` | default | **SHIP** | **HOLD**: MTU_FRAGMENTATION, DELIVERY_NON_DETERMINISTIC, JITTER_BUDGET_BREACHED | **SHIP** |
| `ot_substation` | default | **SHIP** | **HOLD**: MTU_FRAGMENTATION, DELIVERY_NON_DETERMINISTIC, JITTER_BUDGET_BREACHED | **SHIP** |
| `ot_substation` | GC off + pinned (server core 0, client core 1) | **SHIP** | **HOLD**: MTU_FRAGMENTATION, JITTER_BUDGET_BREACHED | **SHIP** |

The candidate gate (Mode C) is **SHIP on all four runs**. Mode B is **HOLD on all four**.

## Key metrics

| Run | Mode | Frames/msg | Delivery | One-way p50 ms | p99 ms | Jitter ms |
|---|---|---|---|---|---|---|
| satcom_geo | A | 1 | 0.982 | 303.09 | 313.27 | 10.18 |
| satcom_geo | B | 3 | 0.970 | 370.47 | 384.99 | 14.52 |
| satcom_geo | C | 1 | 0.990 | 302.48 | 311.99 | 9.52 |
| iot_lpwan | A | 1 | 0.978 | 102.16 | 107.22 | 5.06 |
| iot_lpwan | B | 8 | **0.498** | **28,666.82** | **61,917.09** | **33,250.27** |
| iot_lpwan | C | 1 | 0.988 | 96.48 | 101.02 | 4.54 |
| ot_substation | A | 1 | 1.000 | 1.69 | 2.10 | 0.41 |
| ot_substation | B | 3 | 0.994 | 15.89 | 21.83 | 5.94 |
| ot_substation | C | 1 | 1.000 | 1.38 | 1.67 | 0.29 |
| ot_substation (GC off + pinned) | A | 1 | 0.996 | 1.61 | 2.03 | 0.41 |
| ot_substation (GC off + pinned) | B | 3 | 0.998 | 15.84 | 21.28 | 5.44 |
| ot_substation (GC off + pinned) | C | 1 | 1.000 | 1.38 | 1.64 | 0.26 |

Mode C's one-time handshake (9,098 B over the TCP control channel) took 785 ms on satcom, 1,576 ms
on iot and 40 ms on OT. It is reported separately and is not counted in per-message metrics.

## Diagnosis: physics vs runtime noise

All 14 failures are **link/protocol physics**. None is runtime noise and none is an unresolved
tail. The labelling rules are fixed in `pqc_netgate.compare` and printed in `COMPARISON.md`.

- **MTU fragmentation:** B's 3,441 B payload becomes 3 IP frames at MTU 1280 and 8 at MTU 512.
  A and C are always 1 frame.
- **Fragment-loss amplification:** losing any fragment loses the message. On satcom, B delivered
  0.970 against A's 0.982 and C's 0.990, failing the 0.98 floor. On iot, B delivered 0.498.
- **Serialization and queueing:** on iot, each B message needs about 465 ms of airtime but one is
  offered every 250 ms. The netem queue grows until it overflows, so median latency reaches 28.7 s
  and half the messages are dropped. A and C use about 9% of the link.
- **Systematic signing cost on OT:** ML-DSA-65 signing takes 11.2 ms at p50 and 17 ms at p99. B's
  *median* one-way latency (15.9 ms) is already three times the 5 ms ceiling, before any tail
  effect. The classifier labels it by fragmentation (3 frames/msg) first, but the median-over-ceiling
  rule would also have labelled it physics.

### Runtime-control A/B on ot_substation

| Mode | Metric | Default | GC off + pinned |
|---|---|---|---|
| A | p99 / jitter ms | 2.10 / 0.41 | 2.03 / 0.41 |
| A | sign p99 µs | 245.8 | 183.3 |
| B | p50 / p99 ms | 15.89 / 21.83 | 15.84 / 21.28 |
| B | sign p50 / p99 µs | 11,182 / 17,085 | 11,230 / 16,588 |
| B | verify p99 µs | 1,260.8 | 853.5 |
| C | p99 / jitter ms | 1.67 / 0.29 | 1.64 / 0.26 |
| C | sign p99 µs | 159.7 | 107.7 |

- **The runtime controls change little and flip no verdict.** Turning GC off and pinning CPUs trims
  crypto tail latency by 25–35% (A sign p99, B verify p99, C sign p99). End-to-end p99 moves by
  0.03–0.6 ms.
- **This host's runtime noise is small.** On the Ashland box, A and C pass the strict OT budget
  (5 ms p99, 1.8 ms jitter) with wide margin under default Python. C's p99 of 1.67 ms is a third of
  the ceiling.
- **The earlier container HOLDs were the Mac VM.** The pre-Hetzner HOLDs for A and C on OT came from
  Docker Desktop's VM, not from Python or the protocol.
- **B's OT failure is algorithmic.** B's 15.9 ms median is the same in both runs. Removing GC and
  scheduler jitter does not help, because the cost is the size of the ML-DSA-65 signature and the
  time it takes to sign.
- **B's delivery result is statistical.** B's OT delivery went from 0.994 (3/500 lost, below the
  0.996 floor) to 0.998 between the runs. That is ordinary binomial variation in fragment loss
  (3 frames × 0.1%), not an effect of the runtime controls.

## Exact commands run against Ashland

From `commands.log` (all exit 0; the gate's candidate verdict was SHIP each time):
```bash
PQC_OUT_SUBDIR=ashland-n500/satcom_geo-default    scripts/run_remote_hetzner.sh <ASHLAND_USER@ASHLAND_HOST> satcom_geo    --n 500
PQC_OUT_SUBDIR=ashland-n500/iot_lpwan-default     scripts/run_remote_hetzner.sh <ASHLAND_USER@ASHLAND_HOST> iot_lpwan     --n 500
PQC_OUT_SUBDIR=ashland-n500/ot_substation-default scripts/run_remote_hetzner.sh <ASHLAND_USER@ASHLAND_HOST> ot_substation --n 500
PQC_OUT_SUBDIR=ashland-n500/ot_substation-gc-pinned scripts/run_remote_hetzner.sh <ASHLAND_USER@ASHLAND_HOST> ot_substation --n 500 --gc-disable --pin-cpu 0
```
All four came from one wrapper: `scripts/run_ashland_n500.sh <ASHLAND_USER@ASHLAND_HOST> 0`.

## Code changes for this pass

- **`runner.py`:**
  - New `--gc-disable` and `--pin-cpu <core>` options. `runtime_controls()` applies `gc.disable()`
    and `os.sched_setaffinity` (on Linux).
  - It always restores the previous GC state and CPU affinity in a `finally` block, including when
    the run errors.
  - It records what was actually applied in each mode's log. Every mode in the pinned run shows
    `gc_disabled: true`, server `pinned_cpu: [0]`, client `pinned_cpu: [1]`.
  - The earlier always-on GC-off and `taskset` pinning are removed, so the default run is plain Python.
- **`suite.py`:** the same two options. `--pin-cpu N` puts the server on core N and the client on
  core N+1. The runtime settings are recorded in the report's `environment.runtime_controls`.
- **`scripts/run_remote_hetzner.sh`:** `PQC_OUT_SUBDIR` sets the local results folder. Runtime flags
  pass through to the suite.
- **`scripts/run_ashland_n500.sh`:** new batch wrapper. It runs the four suites, logs each exact
  command and its exit code, and builds `COMPARISON.md`.
- **`pqc_netgate/compare.py`:** new. It writes the cross-run SHIP/HOLD table, the failure
  classification and the runtime A/B comparison.
- **Tests:** 36 total. New tests check GC and affinity restore (including on error), core-pair
  selection, the classification rules, and a rendered comparison built from real dry runs.

## Files

- `COMPARISON.md`: generated comparison and diagnostics.
- `commands.log`: exact commands, start times and exit codes.
- `<profile>-<variant>/determinism-verdict.json`: canonical verdicts with full metrics.
- `<profile>-<variant>/determinism-summary.md`: per-run tables.

Raw per-message logs and pcaps (3.1 MB) stay locally in `out/ashland-n500/*/raw/` and are not committed.
