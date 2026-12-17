"""Real-UDP client/server benchmark harness.

server:  binds UDP data port + TCP control port, verifies frames, acks, logs.
client:  connects control channel, (Mode C: hybrid KEM handshake over TCP),
         sends N sealed frames at absolute deadlines, records sign time + RTT.

Each side writes its raw per-message log to <out-dir>/<mode>.{server,client}.json;
`suite` merges them with the pcap evidence.
"""
from __future__ import annotations

import argparse
import contextlib
import gc
import json
import os
import select
import socket
import struct
import threading
import time
from pathlib import Path

from . import crypto_modes as cm
from .frame import expected_state_chain, make_frame

ACK = struct.Struct("!2sQ")
ACK_MAGIC = b"AK"
IP_PMTUDISC_DONT = 0  # Linux <linux/in.h>; forces kernel IP fragmentation instead of EMSGSIZE


# --------------------------------------------------------------------------- control channel framing
def send_msg(sock: socket.socket, kind: bytes, payload: bytes = b"") -> int:
    data = struct.pack("!4sI", kind, len(payload)) + payload
    sock.sendall(data)
    return len(data)


def recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("control channel closed")
        buf += chunk
    return bytes(buf)


def recv_msg(sock: socket.socket) -> tuple[bytes, bytes, int]:
    kind, ln = struct.unpack("!4sI", recv_exact(sock, 8))
    return kind, recv_exact(sock, ln), 8 + ln


def build_mode_client(mode: str, keys: Path, ctrl: socket.socket) -> tuple[cm.AuthMode, dict | None]:
    me = cm.load_identity(keys / "client.key")
    if mode == cm.ClassicalEd25519.name:
        return cm.ClassicalEd25519(sk=me.ed_sk), None
    if mode == cm.NaiveHybridMLDSA65.name:
        return cm.NaiveHybridMLDSA65(me), None
    server_pub = cm.load_public(keys / "server.pub")
    t0 = time.perf_counter_ns()
    hello, st = cm.client_hello(me)
    nbytes = send_msg(ctrl, b"CHLO", hello)
    kind, resp, n2 = recv_msg(ctrl)
    assert kind == b"SHLO", kind
    key = cm.client_finish(st, resp, server_pub)
    hs = {"bytes": nbytes + n2, "client_hello_bytes": len(hello), "server_hello_bytes": len(resp),
          "ms": (time.perf_counter_ns() - t0) / 1e6, "transport": "tcp-control-channel"}
    return cm.KemBootstrapMAC(key), hs


def client_rekey(ctrl: socket.socket, keys: Path) -> tuple[cm.KemBootstrapMAC, dict]:
    """Mode C rekey over the control channel: a fresh hybrid handshake (new ephemeral X25519 + ML-KEM-768,
    both hellos hybrid-signed), exactly as the first one. The caller is blocked for the whole exchange."""
    me, server_pub = cm.load_identity(keys / "client.key"), cm.load_public(keys / "server.pub")
    t0 = time.perf_counter_ns()
    hello, st = cm.client_hello(me)
    nbytes = send_msg(ctrl, b"RKEY", hello)
    kind, resp, n2 = recv_msg(ctrl)
    assert kind == b"RKAK", kind
    key = cm.client_finish(st, resp, server_pub)
    return cm.KemBootstrapMAC(key), {"bytes": nbytes + n2, "ms": (time.perf_counter_ns() - t0) / 1e6}


def open_any(modes: list, dg: bytes):
    """Server side across a rekey: the newest key first, then the previous one for frames still in flight.
    A MAC failure under every key is an AuthError; a replay is judged by the key that authenticates the frame."""
    err = None
    for m in modes:
        try:
            return m.open(dg)
        except cm.ReplayError:
            raise
        except cm.AuthError as e:
            err = e
    raise err


def build_mode_server(mode: str, keys: Path, ctrl: socket.socket) -> cm.AuthMode:
    client_pub = cm.load_public(keys / "client.pub")
    if mode == cm.ClassicalEd25519.name:
        return cm.ClassicalEd25519(pk=client_pub.ed_pk)
    if mode == cm.NaiveHybridMLDSA65.name:
        return cm.NaiveHybridMLDSA65(client_pub)
    me = cm.load_identity(keys / "server.key")
    kind, hello, _ = recv_msg(ctrl)
    assert kind == b"CHLO", kind
    resp, key = cm.server_respond(hello, client_pub, me)
    send_msg(ctrl, b"SHLO", resp)
    return cm.KemBootstrapMAC(key)


# --------------------------------------------------------------------------- server
def run_server(a: argparse.Namespace) -> None:
    out = Path(a.out_dir)
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 << 20)
    udp.bind((a.bind, a.port))
    lst = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    lst.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    lst.bind((a.bind, a.ctrl_port))
    lst.listen(1)
    print("SERVER_LISTENING", flush=True)
    lst.settimeout(a.accept_timeout)
    ctrl, _ = lst.accept()
    ctrl.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    kind, cfg_raw, _ = recv_msg(ctrl)
    assert kind == b"CONF", kind
    cfg = json.loads(cfg_raw)
    mode = build_mode_server(cfg["mode"], Path(a.keys), ctrl)
    modes = [mode]          # newest first; Mode C rekeys keep the previous key for in-flight frames
    chain = expected_state_chain(cfg["n"])
    send_msg(ctrl, b"RDY!")

    recs: list[dict] = []
    last_rx = time.monotonic()
    accepted_last = -1
    delivered = set()
    # The control channel has its own thread: reading a ~5.7 KB RKEY over a shaped TCP link takes RTTs, and the
    # datagram path must not wait behind it. `ctl` is only written by that thread (reference swaps are atomic).
    ctl = {"modes": modes, "rekeys": 0, "done_at": None, "error": None}

    def control_loop() -> None:
        try:
            while True:
                kind, payload, _ = recv_msg(ctrl)
                if kind == b"DONE":
                    ctl["done_at"] = time.monotonic()
                    return
                if kind == b"RKEY":
                    me = cm.load_identity(Path(a.keys) / "server.key")
                    resp, key = cm.server_respond(payload, cm.load_public(Path(a.keys) / "client.pub"), me)
                    new = cm.KemBootstrapMAC(key)
                    ctl["modes"] = [new, ctl["modes"][0]]   # switch before RKAK: the client seals with it after
                    ctl["rekeys"] += 1
                    send_msg(ctrl, b"RKAK", resp)
        except Exception as e:  # noqa: BLE001 - surfaced in the result, ends the run via done_at
            ctl["error"] = repr(e)
            ctl["done_at"] = time.monotonic()

    th_ctl = threading.Thread(target=control_loop, daemon=True)
    th_ctl.start()
    while True:
        now = time.monotonic()
        done_at = ctl["done_at"]
        if done_at is not None and (len(delivered) >= cfg["n"] or now - last_rx > a.quiet_s or now - done_at > a.hard_cap_s):
            break
        r, _, _ = select.select([udp], [], [], 0.05)
        if udp not in r:
            continue
        modes = ctl["modes"]
        dg, addr = udp.recvfrom(65535)
        t_arr = time.monotonic_ns()
        last_rx = time.monotonic()
        v0 = time.perf_counter_ns()
        rec = {"arrival_idx": len(recs), "bytes": len(dg)}
        try:
            fr = open_any(modes, dg)
        except cm.ReplayError as e:
            rec.update(status="replay_rejected", verify_us=(time.perf_counter_ns() - v0) / 1e3, err=str(e))
            recs.append(rec)
            continue
        except cm.AuthError as e:
            rec.update(status="auth_fail", verify_us=(time.perf_counter_ns() - v0) / 1e3, err=str(e))
            recs.append(rec)
            continue
        verify_us = (time.perf_counter_ns() - v0) / 1e3
        t_ver = time.monotonic_ns()
        udp.sendto(ACK.pack(ACK_MAGIC, fr.seq_no), addr)
        in_order = fr.seq_no > accepted_last
        dup = fr.seq_no in delivered
        accepted_last = max(accepted_last, fr.seq_no)
        delivered.add(fr.seq_no)
        rec.update(status="ok", seq=fr.seq_no, verify_us=verify_us,
                   one_way_ms=(t_ver - fr.timestamp_ns) / 1e6,
                   arrival_to_verified_us=(t_ver - t_arr) / 1e3,
                   in_order=in_order, duplicate=dup,
                   state_ok=fr.seq_no < len(chain) and fr.state_hash == chain[fr.seq_no])
        recs.append(rec)

    th_ctl.join(timeout=5)
    modes, rekeys = ctl["modes"], ctl["rekeys"]
    result = {"mode": cfg["mode"], "runtime": a.runtime, "n": cfg["n"], "records": recs, "rekeys": rekeys,
              "control_error": ctl["error"],
              "replays_rejected": getattr(mode, "replays_rejected", 0) + sum(
                  getattr(m, "replays_rejected", 0) for m in modes if m is not mode)}
    (out / f"{cfg['mode']}.server.json").write_text(json.dumps(result))
    try:
        send_msg(ctrl, b"BYE!")
    except OSError:
        pass
    ctrl.close(); udp.close(); lst.close()


# --------------------------------------------------------------------------- client
def run_client(a: argparse.Namespace) -> None:
    out = Path(a.out_dir)
    ctrl = None
    deadline = time.monotonic() + a.connect_timeout
    while ctrl is None:
        try:
            ctrl = socket.create_connection((a.server, a.ctrl_port), timeout=a.connect_timeout)
        except OSError:
            if time.monotonic() > deadline:
                raise
            time.sleep(0.1)
    ctrl.settimeout(None)
    ctrl.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    # Un-amortized runs: the schedule starts at the session request (cold start), so setup and handshake time
    # count against the first messages, and frames carry their scheduled send time (latency from schedule).
    unamortized = a.cold_start or a.rekey_every > 0
    t_request = time.monotonic_ns()
    send_msg(ctrl, b"CONF", json.dumps({"mode": a.mode, "n": a.n, "interval_ms": a.interval_ms}).encode())
    mode, hs = build_mode_client(a.mode, Path(a.keys), ctrl)
    kind, _, _ = recv_msg(ctrl)
    assert kind == b"RDY!", kind
    t_ready = time.monotonic_ns()

    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    if hasattr(socket, "IP_MTU_DISCOVER"):  # Linux: allow kernel fragmentation (DF clear)
        udp.setsockopt(socket.IPPROTO_IP, socket.IP_MTU_DISCOVER, IP_PMTUDISC_DONT)
    udp.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4 << 20)
    udp.connect((a.server, a.port))

    chain = expected_state_chain(a.n)
    send_ns = [0] * a.n
    rtt = [None] * a.n
    stop = threading.Event()

    def ack_loop() -> None:
        udp.settimeout(0.1)
        while not stop.is_set():
            try:
                data = udp.recv(64)
            except (socket.timeout, OSError):
                continue
            t = time.monotonic_ns()
            if len(data) == ACK.size:
                magic, seq = ACK.unpack(data)
                if magic == ACK_MAGIC and seq < a.n and rtt[seq] is None:
                    rtt[seq] = (t - send_ns[seq]) / 1e6

    th = threading.Thread(target=ack_loop, daemon=True)
    th.start()

    for _ in range(3):  # warm caches/allocators; not sent, not measured
        mode.seal(make_frame(0, chain[0], 0))
    sign_us, late_us, send_err = [], [], []
    interval_ns = int(a.interval_ms * 1e6)
    t0 = t_request if a.cold_start else time.monotonic_ns() + 50_000_000
    rekeys = []
    can_rekey = a.rekey_every > 0 and isinstance(mode, cm.KemBootstrapMAC)
    pending: dict = {}          # async rekey in flight: {"thread", "box", "at_seq"}; the old key seals meanwhile

    def _take(p):
        if "r" not in p["box"]:
            raise RuntimeError(f"rekey started at seq {p['at_seq']} failed")
        return p["box"]["r"]

    for i in range(a.n):
        target = t0 + i * interval_ns
        if pending and not pending["thread"].is_alive():
            mode, rk = _take(pending)
            rekeys.append({"at_seq": pending["at_seq"], "switched_at_seq": i, **rk})
            pending = {}
        if can_rekey and i > 0 and i % a.rekey_every == 0:
            if not a.rekey_async:
                mode, rk = client_rekey(ctrl, Path(a.keys))
                rekeys.append({"at_seq": i, "switched_at_seq": i, **rk})
            elif not pending:   # one handshake in flight at a time
                box: dict = {}
                th_rk = threading.Thread(target=lambda b=box: b.setdefault("r", client_rekey(ctrl, Path(a.keys))),
                                         daemon=True)
                pending = {"thread": th_rk, "box": box, "at_seq": i}
                th_rk.start()
        while True:
            rem = target - time.monotonic_ns()
            if rem <= 0:
                break
            time.sleep(rem / 1e9 if rem > 2_000_000 else 0)
        ts = time.monotonic_ns()
        send_ns[i] = ts
        late_us.append((ts - target) / 1e3)
        s0 = time.perf_counter_ns()
        dg = mode.seal(make_frame(i, chain[i], target if unamortized else ts))
        sign_us.append((time.perf_counter_ns() - s0) / 1e3)
        try:
            udp.send(dg)
            send_err.append(None)
        except OSError as e:
            send_err.append(e.errno)
    if pending:                 # never interleave DONE with a handshake on the control channel
        pending["thread"].join()
        rekeys.append({"at_seq": pending["at_seq"], "switched_at_seq": None, **_take(pending)[1]})
    send_msg(ctrl, b"DONE", json.dumps({"sent": a.n}).encode())
    ctrl.settimeout(a.bye_timeout)
    try:
        while recv_msg(ctrl)[0] != b"BYE!":
            pass
    except (OSError, ConnectionError):
        pass
    stop.set()
    th.join(1)
    result = {"mode": a.mode, "runtime": a.runtime, "n": a.n, "interval_ms": a.interval_ms, "datagram_bytes": mode.datagram_size(),
              "auth_bytes": mode.tag_size, "sign_us": sign_us, "sched_late_us": late_us, "rtt_ms": rtt,
              "send_errno": send_err, "handshake": hs, "rekeys": rekeys,
              "unamortized": {"cold_start": a.cold_start, "rekey_every": a.rekey_every, "rekey_async": a.rekey_async,
                              "latency_from": "schedule" if unamortized else "seal",
                              "setup_ms": (t_ready - t_request) / 1e6}}
    (out / f"{a.mode}.client.json").write_text(json.dumps(result))
    ctrl.close(); udp.close()


@contextlib.contextmanager
def runtime_controls(gc_disable: bool = False, pin_cpu: int | None = None):
    """Optional runtime-determinism controls; previous GC and affinity state is always restored.

    Yields a dict describing what was actually applied (recorded in the per-mode logs).
    """
    gc_was = gc.isenabled()
    has_aff = hasattr(os, "sched_setaffinity")
    aff_was = os.sched_getaffinity(0) if has_aff else None
    applied = {"gc_disabled": False, "pinned_cpu": None, "pin_requested": pin_cpu,
               "pin_supported": has_aff}
    try:
        if pin_cpu is not None and has_aff:
            os.sched_setaffinity(0, {pin_cpu})
            applied["pinned_cpu"] = sorted(os.sched_getaffinity(0))
        if gc_disable:
            gc.collect()  # start from a clean heap so the disabled window does not inherit garbage
            gc.disable()
            applied["gc_disabled"] = True
        yield applied
    finally:
        if gc_was:
            gc.enable()
        else:
            gc.disable()
        if has_aff and aff_was is not None:
            os.sched_setaffinity(0, aff_was)


def provision(keys: Path) -> None:
    keys.mkdir(parents=True, exist_ok=True)
    for who in ("client", "server"):
        cm.save_identity(cm.HybridIdentity.generate(), keys / f"{who}.key", keys / f"{who}.pub")


def main(argv: list[str] | None = None) -> None:
    p = argparse.ArgumentParser(prog="pqc_netgate.runner")
    sub = p.add_subparsers(dest="cmd", required=True)
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--port", type=int, default=47000)
    common.add_argument("--ctrl-port", type=int, default=47001)
    common.add_argument("--keys", required=True)
    common.add_argument("--out-dir", required=True)
    common.add_argument("--gc-disable", action="store_true", help="gc.disable() for the run (restored after)")
    common.add_argument("--pin-cpu", type=int, default=None, metavar="CORE",
                        help="os.sched_setaffinity to one core (Linux; restored after)")
    s = sub.add_parser("server", parents=[common])
    s.add_argument("--bind", default="10.200.1.2")
    s.add_argument("--quiet-s", type=float, default=3.0)
    s.add_argument("--hard-cap-s", type=float, default=120.0)
    s.add_argument("--accept-timeout", type=float, default=60.0)
    c = sub.add_parser("client", parents=[common])
    c.add_argument("--server", default="10.200.1.2")
    c.add_argument("--mode", choices=cm.MODE_NAMES, required=True)
    c.add_argument("--n", type=int, default=500)
    c.add_argument("--interval-ms", type=float, default=20.0)
    c.add_argument("--connect-timeout", type=float, default=30.0)
    c.add_argument("--bye-timeout", type=float, default=300.0)
    c.add_argument("--cold-start", action="store_true",
                   help="schedule from the session request: setup/handshake time counts against the first messages")
    c.add_argument("--rekey-every", type=int, default=0, metavar="K",
                   help="Mode C: a fresh hybrid handshake before every K-th message (0: never)")
    c.add_argument("--rekey-async", action="store_true",
                   help="Mode C: run each rekey handshake in the background; the old key seals until it completes")
    k = sub.add_parser("provision")
    k.add_argument("--keys", required=True)
    a = p.parse_args(argv)
    if a.cmd == "provision":
        provision(Path(a.keys))
    else:
        os.makedirs(a.out_dir, exist_ok=True)
        with runtime_controls(a.gc_disable, a.pin_cpu) as applied:
            a.runtime = applied
            (run_server if a.cmd == "server" else run_client)(a)


if __name__ == "__main__":
    main()
