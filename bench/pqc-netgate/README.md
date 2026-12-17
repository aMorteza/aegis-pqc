# pqc-netgate — NITL PQC determinism testbed

Proves on a real (namespace-isolated, netem-shaped) wire why per-packet PQC signatures
break determinism on constrained links, and that KEM bootstrap + symmetric MAC restores it.

| Mode | Per-msg auth | UDP payload |
|---|---|---|
| A `classical_ed25519` | Ed25519, 64 B | 132 B |
| B `naive_hybrid_mldsa65` | Ed25519 ‖ ML-DSA-65, 3373 B | 3441 B |
| C `pqc_kem_bootstrap_mac` | HMAC-SHA256/128, 16 B (+ one-time hybrid X25519+ML-KEM-768 handshake, hybrid-signed, over TCP control) | 84 B |

## Run
```bash
# macOS: unit tests + loopback dry-run (real crypto/UDP; no wire evidence -> always HOLD)
scripts/run_remote_hetzner.sh --local satcom_geo
# Linux runner over SSH: rsync, .venv bootstrap, netns suite, pull ./out/
scripts/run_remote_hetzner.sh <HETZNER_USER@HETZNER_IP> satcom_geo   # or iot_lpwan | ot_substation
```
Extra args pass through to the suite, e.g. `--n 200`, `--candidate naive_hybrid_mldsa65`.
Exit code: 0 = candidate mode SHIP, 3 = HOLD.

Un-amortized runs (latency is then measured from each message's scheduled send time, so stalls count):
`--cold-start` charges session setup and Mode C's handshake to the first messages. `--rekey-every K` runs a fresh
signed hybrid handshake every K messages (Mode C). `--rekey-async` keeps sealing with the old key while the
handshake runs. The matrix is in `scripts/run_unamortized.sh` and `scripts/run_unamortized_async.sh`; results
and classification are in [`results/ashland-unamortized`](results/ashland-unamortized/README.md).

`python -m pqc_netgate.caps --profile <link>` writes Aegis `.aegis/transport-caps.json` for the profile's MTU.
The Layer 5 `transport_boundary_check` then uses the same datagram limit as this verdict.

## Evidence
- `out/determinism-verdict.json` — canonical report (`verdict`, per-mode `verdicts`, `failure_codes`, metrics, policy).
- `out/determinism-summary.md` — side-by-side table.
- `out/raw/<profile>/` — per-message client/server logs + `*.pcap` (tcpdump on `veth_s`, post-netem).

Wire frames are counted from the pcap (grouped by IP ID), never estimated. Thresholds in
`profiles/links.json` are derived from the link budget (rules in the file) and are not tuned to results.

## Notes
- Linux runner needs glibc ≥ 2.34 (pqcrypto wheels): Ubuntu 24.04 / Debian 12 OK, x86_64 or aarch64.
- All `ip`/`ethtool`/`tc` changes live in `ns_pqc_client`/`ns_pqc_server`; the veth pair is created
  inside them, so the root namespace (eth0, routes, SSH) is never touched. Teardown via `trap`.
- Timings are Python-level (`perf_counter_ns`, `CLOCK_MONOTONIC`); on noisy VMs the strict OT
  jitter budget (1.8 ms) can fail for any mode, which the gate reports honestly.
