# Un-amortized runs: cold-start bursts and frequent Mode C rekeys (Ashland, 2026-12-17)

The [`ashland-n500`](../ashland-n500/README.md) baseline spreads Mode C's single hybrid handshake over 500
messages. This set removes that amortization in two ways:

- **Cold-start bursts** (`--cold-start`): latency runs from the session request, so the control-plane setup and
  Mode C's handshake count against the first messages. Bursts are 20 to 50 messages.
- **Frequent rekeys** (`--rekey-every K`): a fresh signed hybrid X25519 + ML-KEM-768 handshake runs every K messages.

Both use the same Linux netns/netem harness, the same real Ed25519, ML-DSA-65 and ML-KEM-768 operations, real
UDP, and the **unchanged** `profiles/links.json` thresholds. Latency runs from each message's *scheduled* send
time, so stalls count against the data plane.

## Methodology checks

- **Baseline unchanged.** Re-judging the four committed `ashland-n500` verdicts with this oracle gives identical
  verdicts, failure codes and definitions. The default path (no new flags) keeps the old latency definition.
- **Baseline reproduced with the shipped runner.** Re-running the three `-default` profiles at n = 500 with the
  final runner (control-channel thread included) gives the same verdicts for all nine modes. Mode C SHIPs
  everywhere. One failure code differs: ot_substation's hybrid B did not trip `DELIVERY_NON_DETERMINISTIC` this
  time. That is random netem loss at a borderline ratio (0.1 % per fragment × 3 fragments against a 0.996
  floor), and B still HOLDs on `MTU_FRAGMENTATION` and jitter. The scratch output is not committed.
- **Harness fix found by this run.** The first pass had the server read the control channel in its datagram
  loop. Reading a ~4.6 KB RKEY over a shaped TCP link blocked UDP processing. The control channel now has its
  own thread. Async ot_substation p99 fell from 38.8 to 15.2 ms; nothing else changed class. Every row below is
  from the fixed harness.
- **Rekey modes.** `--rekey-async` is a labeled protocol variant: the old key keeps sealing until the new
  handshake completes. The blocking rows are the primary result, and an async SHIP is reported as that variant
  only.

## Results (candidate: Mode C, `pqc_kem_bootstrap_mac`)

| Profile (link) | Run | A: classical | B: hybrid per-packet | C: KEM + MAC | C: what failed |
|---|---|---|---|---|---|
| ot_substation (10 Mbit, 1 ms, MTU 1280) | burst 50 | HOLD | HOLD | HOLD | jitter: first message 49.2 ms (A: 5.7) |
| | rekey every 25, blocking | SHIP | HOLD | HOLD | jitter: p99 24.9 ms over 1.8 ms budget |
| | rekey every 25, async | SHIP | HOLD | HOLD | jitter: p99 15.2 ms |
| satcom_geo (512 kbit, 300 ms, MTU 1280) | burst 20 | HOLD | HOLD | HOLD | jitter: first message 1110 ms (A: 918) |
| | rekey every 50, blocking | SHIP | HOLD | HOLD | jitter: p99 983 ms (each rekey stalls the data plane about one RTT plus serialization) |
| | rekey every 50, async | SHIP | HOLD | **SHIP** | (p99 312 ms, jitter 9.7 ms) |
| iot_lpwan (64 kbit, 80 ms, MTU 512) | burst 20 | HOLD | HOLD | HOLD | jitter: first message 1633 ms (A: 316); 1 of 20 lost |
| | rekey every 25, blocking | SHIP | HOLD | HOLD | jitter: p99 1362 ms |
| | rekey every 25, async | SHIP | HOLD | HOLD | jitter: p99 524 ms over 30 ms budget |

Across all nine runs Mode C had **zero auth failures**, kept order, and rejected no replays. Every frame
sealed under the previous key during an async rekey verified.

The handshake cost (`rekey_ms` p50) was 41 ms on ot_substation, 786 ms on satcom_geo and 1,500 ms on iot_lpwan.
Each rekey moved 9,098 bytes.

B held in every run: `MTU_FRAGMENTATION` (3 frames at MTU 1280, 8 at MTU 512). On iot_lpwan, B's queue
grows without bound: p50 is 10.8 s, because a 3.4 KB signature takes 0.42 s at 64 kbit and messages arrive
every 0.25 s.

## Classification

| Failure | Class | Why |
|---|---|---|
| B: `MTU_FRAGMENTATION`, and its delivery and latency failures | **physics** | A 3,373-byte signature does not fit a 1,280 or 512-byte MTU. On LPWAN the bandwidth cannot carry it at the message rate. |
| Cold-start bursts: every mode HOLDs, including classical A | **definition, not mode physics** | The steady-state jitter budget (p99 minus p50) charges the session setup to message 1, and with n ≤ 50, p99 is that first message. A time-to-first-message budget would be the right gate; the policy has none, and it is not changed here. The comparison that means something is the first-message delta in the next row. |
| C's first-message delta over A: +43 ms (ot), +192 ms (satcom), +1,317 ms (lpwan) | **physics** | One extra handshake: signed hybrid hello and reply, about 9.1 KB, plus RTTs, at the link rate. Per message, C beats B from message 1 on ot_substation (49 vs 54 ms). On satcom_geo and iot_lpwan it leads from message 3 (914 vs 947 ms; 1164 vs 1228 ms). From there B's queue keeps growing and C's drains. |
| C, blocking rekey: jitter on all three links | **implementation choice** | The data plane waits for the handshake round trips. The same link SHIPs on satcom_geo when the rekey runs asynchronously. |
| C, async rekey on iot_lpwan: p99 524 ms | **physics** | The ~4.6 KB hello takes about 0.6 s at 64 kbit, longer than the 250 ms message interval. The frames sent with it queue behind it on the shared shaped link (the slowest messages are seq 25, 50 and 75, exactly the rekey points). No scheduling fixes this on an in-band channel. |
| C, async rekey on ot_substation: p99 15.2 ms | **mostly physics, plus runtime** | Serializing the hello at 10 Mbit takes about 3.7 ms, which alone exceeds the 1.8 ms jitter budget for the coincident frame. The remaining ~10 ms is attributed to in-process CPU and GIL contention while the handshake is computed. This has not been isolated, for example with a separate handshake process. |
| Delivery below the ratio (C on lpwan burst: 19 of 20) | **physics** | netem loss of 1 to 1.5 %. At n = 20 one lost message is 5 %. |
| Server read the control channel inline (first pass) | **harness, fixed** | See Methodology checks. |

## What this says about equivalence

On these links Mode C is equivalent to the old per-packet mode in the steady state (`ashland-n500`) and on
satcom with asynchronous rekeys. It is **not** equivalent:

- in a short cold-start burst on iot_lpwan;
- with in-band rekeys every 25 messages on iot_lpwan or ot_substation.

The handshake's bytes and round trips are real costs on those links. The equivalence claim therefore has to
state a rekey interval and a session lifetime that each link can carry (lifecycle axis in
[`docs/ROADMAP.md`](../../../../docs/ROADMAP.md#cryptographic-mode-equivalence-definition-adopted)). It must not
loosen the jitter budget.

## Reproduce

```sh
scripts/run_unamortized.sh <user@host>         # cold-start bursts and blocking rekeys
scripts/run_unamortized_async.sh <user@host>   # async rekeys
```

All `ip`, `ethtool` and `tc` changes stay inside `ns_pqc_client` and `ns_pqc_server`. This directory keeps
verdicts and summaries only. The pcaps and per-frame records stay in `out/`, which git ignores.
