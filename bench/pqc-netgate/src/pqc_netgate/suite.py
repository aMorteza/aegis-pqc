"""Suite orchestrator: run all modes for one link profile, capture wire evidence, gate.

--netns   real run inside ns_pqc_client/ns_pqc_server (root; namespaces already up
          via scripts/netns_harness.sh). Wire frames counted from tcpdump pcap.
--dry-run loopback on any OS (macOS ok). Real crypto + real UDP, but no netem and
          no wire evidence -> verdict HOLD(NO_WIRE_EVIDENCE) by construction.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import platform
import signal
import statistics
import subprocess
import sys
import time
from importlib import metadata
from pathlib import Path

from . import crypto_modes as cm
from . import oracle
from .pcap import frames_per_message
from .runner import provision

NS_C, NS_S = "ns_pqc_client", "ns_pqc_server"
IP_C, IP_S = "10.200.1.1", "10.200.1.2"
PORT, CTRL = 47000, 47001
ROOT = Path(__file__).resolve().parents[2]


def pct(xs: list[float], q: float) -> float | None:
    """Nearest-rank percentile (deterministic, no interpolation)."""
    if not xs:
        return None
    s = sorted(xs)
    k = max(0, min(len(s) - 1, int(-(-q * len(s) // 100)) - 1))
    return round(s[k], 4)


def dist(xs: list[float]) -> dict:
    if not xs:
        return {"n": 0, "p50": None, "p99": None, "max": None, "mean": None}
    return {"n": len(xs), "p50": pct(xs, 50), "p99": pct(xs, 99), "max": round(max(xs), 4),
            "mean": round(statistics.fmean(xs), 4)}


def rfc3550_jitter(one_way_ms: list[float]) -> float | None:
    if len(one_way_ms) < 2:
        return None
    j = 0.0
    for a, b in zip(one_way_ms, one_way_ms[1:]):
        j += (abs(b - a) - j) / 16.0
    return round(j, 4)


def merge(client: dict, server: dict, wire: dict) -> dict:
    n = client["n"]
    ok = [r for r in server["records"] if r["status"] == "ok"]
    uniq = {r["seq"] for r in ok}
    lat = [r["one_way_ms"] for r in ok]
    l = dist(lat)
    reordered = sum(1 for r in ok if not r["in_order"])
    mismatch = sum(1 for r in ok if not r["state_ok"])
    dups = sum(1 for r in ok if r["duplicate"])
    return {
        "mode": client["mode"],
        "n_sent": n,
        "n_delivered": len(uniq),
        "delivery_ratio": round(len(uniq) / n, 6) if n else 0.0,
        "interval_ms": client["interval_ms"],
        "datagram_bytes": client["datagram_bytes"],
        "auth_bytes": client["auth_bytes"],
        "latency_ms": l,
        "jitter_ms": round(l["p99"] - l["p50"], 4) if l["p99"] is not None else None,
        "rfc3550_jitter_ms": rfc3550_jitter(lat),
        "rtt_ms": dist([x for x in client["rtt_ms"] if x is not None]),
        "sign_us": dist(client["sign_us"]),
        "verify_us": dist([r["verify_us"] for r in ok]),
        "sched_late_us": dist(client["sched_late_us"]),
        "send_errors": sum(1 for e in client["send_errno"] if e is not None),
        "state": {
            "order_preserved": reordered == 0 and mismatch == 0 and dups == 0,
            "reordered_accepted": reordered,
            "hash_mismatches": mismatch,
            "duplicates_accepted": dups,
            "replays_rejected": server.get("replays_rejected", 0),
            "auth_failures": sum(1 for r in server["records"] if r["status"] == "auth_fail"),
        },
        "wire": wire,
        "handshake": client.get("handshake"),
        "unamortized": {**(client.get("unamortized") or {"cold_start": False, "rekey_every": 0,
                                                         "latency_from": "seal"}),
                        "rekeys": len(client.get("rekeys") or []),
                        "rekey_ms": dist([r["ms"] for r in client.get("rekeys") or []]),
                        "rekey_bytes_total": sum(r["bytes"] for r in client.get("rekeys") or []),
                        "first_message_ms": next((r["one_way_ms"] for r in sorted(ok, key=lambda r: r["seq"])
                                                  if r["seq"] == 0), None)},
        "runtime": {"server": server.get("runtime"), "client": client.get("runtime")},
    }


def wire_from_pcap(pcap: Path, iface_delta: dict) -> dict:
    fp = frames_per_message(pcap, IP_C, PORT)
    per = fp["per_seq"]
    frames = [v["frames"] for v in per.values()]
    wbytes = [v["bytes"] for v in per.values()]
    return {
        "evidence": "pcap:veth_s (post-netem, tcpdump)",
        "messages_observed": len(per),
        "max_frames_per_msg": max(frames) if frames else None,
        "mean_frames_per_msg": round(statistics.fmean(frames), 4) if frames else None,
        "mean_wire_bytes_per_msg": round(statistics.fmean(wbytes), 2) if wbytes else None,
        "orphan_fragment_frames": fp["orphan_frames"],
        "total_udp_frames": fp["total_frames"],
        "total_udp_wire_bytes": fp["total_bytes"],
        "iface_counters_delta": iface_delta,
    }


def _sysfs(ns: str, iface: str) -> dict:
    out = {}
    for k in ("rx_packets", "rx_bytes", "tx_packets", "tx_bytes"):
        r = subprocess.run(["ip", "netns", "exec", ns, "cat", f"/sys/class/net/{iface}/statistics/{k}"],
                           capture_output=True, text=True)
        out[k] = int(r.stdout.strip()) if r.returncode == 0 and r.stdout.strip() else None
    return out


def _wait_line(proc: subprocess.Popen, stream, needle: str, timeout: float) -> None:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        line = stream.readline()
        if not line:
            if proc.poll() is not None:
                raise RuntimeError(f"process exited before '{needle}' (rc={proc.returncode})")
            continue
        if needle in (line.decode() if isinstance(line, bytes) else line):
            return
    raise TimeoutError(needle)


def timing_for(link: dict) -> tuple[float, float]:
    """Server drain timing derived from the link (not tuned per result)."""
    one_way_s = (link["delay_ms"] + 4 * link["jitter_ms"]) / 1000
    rate_bps = link["rate_kbit"] * 1000
    queue_drain_s = link.get("netem_limit", 1000) * link["mtu"] * 8 / rate_bps
    quiet = max(3.0, 4 * one_way_s + 1.0)
    return quiet, queue_drain_s + 4 * one_way_s + 10.0


def pin_pair(core: int, ncpu: int) -> tuple[int, int]:
    """Server on `core`, client on the next core (same core only on a 1-CPU host)."""
    return core % ncpu, (core + 1) % ncpu if ncpu >= 2 else core % ncpu


def runtime_args(a: argparse.Namespace) -> tuple[list[str], list[str]]:
    srv, cli = [], []
    if a.gc_disable:
        srv.append("--gc-disable"); cli.append("--gc-disable")
    if a.pin_cpu is not None:
        s, c = pin_pair(a.pin_cpu, os.cpu_count() or 1)
        srv += ["--pin-cpu", str(s)]; cli += ["--pin-cpu", str(c)]
    return srv, cli


def unamortized_args(a: argparse.Namespace) -> list[str]:
    out = ["--cold-start"] if a.cold_start else []
    out += ["--rekey-every", str(a.rekey_every)] if a.rekey_every else []
    return out + (["--rekey-async"] if getattr(a, "rekey_async", False) and a.rekey_every else [])


def run_mode(mode: str, prof: dict, a: argparse.Namespace, raw: Path, keys: Path) -> dict:
    link = prof["link"]
    n = a.n or prof["n"]
    interval = a.interval_ms or prof["send_interval_ms"]
    quiet, cap = timing_for(link)
    env = dict(os.environ, PYTHONPATH=str(ROOT / "src"))
    py = [sys.executable, "-m", "pqc_netgate.runner"]
    bind = IP_S if a.netns else "127.0.0.1"
    srv_cmd = py + ["server", "--bind", bind, "--keys", str(keys), "--out-dir", str(raw),
                    "--quiet-s", str(quiet), "--hard-cap-s", str(cap)]
    cli_cmd = py + ["client", "--server", bind, "--mode", mode, "--n", str(n), "--interval-ms", str(interval),
                    "--keys", str(keys), "--out-dir", str(raw), "--bye-timeout", str(cap + 60)]
    tcpdump = None
    pcap = raw / f"{mode}.pcap"
    srv_rt, cli_rt = runtime_args(a)
    srv_cmd += srv_rt
    cli_cmd += cli_rt + unamortized_args(a)
    if a.netns:
        srv_cmd = ["ip", "netns", "exec", NS_S] + srv_cmd
        cli_cmd = ["ip", "netns", "exec", NS_C] + cli_cmd
        before = {"veth_s": _sysfs(NS_S, "veth_s"), "veth_c": _sysfs(NS_C, "veth_c")}
        fh = open(pcap, "wb")
        tcpdump = subprocess.Popen(
            ["ip", "netns", "exec", NS_S, "tcpdump", "-i", "veth_s", "-U", "-n", "-s", "128", "-w", "-",
             f"ip src {IP_C} and ip proto 17"], stdout=fh, stderr=subprocess.PIPE)
        _wait_line(tcpdump, tcpdump.stderr, "listening on", 10)
    print(f"[suite] {mode}: n={n} interval={interval}ms quiet={quiet:.1f}s cap={cap:.0f}s", flush=True)
    srv = subprocess.Popen(srv_cmd, env=env, stdout=subprocess.PIPE, text=True)
    try:
        _wait_line(srv, srv.stdout, "SERVER_LISTENING", 15)
        subprocess.run(cli_cmd, env=env, check=True)
        srv.wait(timeout=cap + 120)
    finally:
        if srv.poll() is None:
            srv.kill()
        if tcpdump is not None:
            time.sleep(0.5)
            tcpdump.send_signal(signal.SIGINT)
            tcpdump.wait(10)
            fh.close()
    if srv.returncode != 0:
        raise RuntimeError(f"server failed rc={srv.returncode}")
    client = json.loads((raw / f"{mode}.client.json").read_text())
    server = json.loads((raw / f"{mode}.server.json").read_text())
    if a.netns:
        after = {"veth_s": _sysfs(NS_S, "veth_s"), "veth_c": _sysfs(NS_C, "veth_c")}
        delta = {i: {k: (after[i][k] - before[i][k]) if None not in (after[i][k], before[i][k]) else None
                     for k in after[i]} for i in after}
        delta["note"] = "interface totals include TCP control channel and ACKs; gate uses pcap per-message counts"
        wire = wire_from_pcap(pcap, delta)
    else:
        wire = {"evidence": "dry-run, unmeasured", "max_frames_per_msg": None, "mean_frames_per_msg": None,
                "mean_wire_bytes_per_msg": None}
    return merge(client, server, wire)


def environment(a: argparse.Namespace) -> dict:
    def ver(p: str) -> str | None:
        try:
            return metadata.version(p)
        except metadata.PackageNotFoundError:
            return None
    srv_rt, cli_rt = runtime_args(a)
    return {"dry_run": not a.netns, "cpu_count": os.cpu_count(),
            "runtime_controls": {"gc_disable": a.gc_disable, "pin_cpu": a.pin_cpu,
                                 "server_args": srv_rt, "client_args": cli_rt},
            "unamortized": {"cold_start": a.cold_start, "rekey_every": a.rekey_every,
                            "rekey_async": bool(a.rekey_async and a.rekey_every),
                            "latency_from": "schedule" if (a.cold_start or a.rekey_every) else "seal"},
            "platform": platform.platform(), "machine": platform.machine(),
            "python": platform.python_version(), "pqcrypto": ver("pqcrypto"), "cryptography": ver("cryptography"),
            "generated_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="pqc_netgate.suite")
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--netns", action="store_true")
    g.add_argument("--dry-run", action="store_true")
    p.add_argument("--profile", default="satcom_geo")
    p.add_argument("--profiles", default=str(ROOT / "profiles" / "links.json"))
    p.add_argument("--modes", default=",".join(cm.MODE_NAMES))
    p.add_argument("--n", type=int, default=None, help="override profile n (default 500)")
    p.add_argument("--interval-ms", type=float, default=None, help="override profile send interval")
    p.add_argument("--gc-disable", action="store_true", help="runtime control: gc.disable() in server+client")
    p.add_argument("--pin-cpu", type=int, default=None, metavar="CORE",
                   help="runtime control: pin server to CORE, client to CORE+1 (Linux)")
    p.add_argument("--cold-start", action="store_true",
                   help="un-amortized: schedule from the session request, latency from scheduled send time")
    p.add_argument("--rekey-every", type=int, default=0, metavar="K",
                   help="un-amortized: Mode C runs a fresh hybrid handshake before every K-th message")
    p.add_argument("--rekey-async", action="store_true",
                   help="with --rekey-every: rekey in the background, keep sealing with the old key until it completes")
    p.add_argument("--candidate", default=cm.KemBootstrapMAC.name, help="mode whose verdict is the top-level gate")
    p.add_argument("--out", default=str(ROOT / "out"))
    a = p.parse_args(argv)

    profiles = json.loads(Path(a.profiles).read_text())["profiles"]
    prof = profiles[a.profile]
    out = Path(a.out)
    raw = out / "raw" / a.profile
    keys = out / "keys"
    raw.mkdir(parents=True, exist_ok=True)
    provision(keys)  # fresh out-of-band enrollment per suite run

    metrics = [run_mode(m, prof, a, raw, keys) for m in a.modes.split(",")]
    report = oracle.build_report(a.profile, prof, metrics, environment(a), a.candidate)
    (out / "determinism-verdict.json").write_text(oracle.canonical_json(report))
    (out / f"determinism-verdict.{a.profile}.json").write_text(oracle.canonical_json(report))
    md = oracle.markdown_table(report)
    (out / "determinism-summary.md").write_text(md)
    (out / f"determinism-summary.{a.profile}.md").write_text(md)
    print(md)
    if "SUDO_UID" in os.environ:  # hand results back to the invoking user
        uid, gid = int(os.environ["SUDO_UID"]), int(os.environ.get("SUDO_GID", "0"))
        for path in [out, *out.rglob("*")]:
            os.chown(path, uid, gid)
    return 0 if report["verdict"] == "SHIP" else 3


if __name__ == "__main__":
    sys.exit(main())
