"""pcap parser (on a constructed pcap of known frames) + real-UDP loopback dry-run."""
import json
import struct

from pqc_netgate import suite
from pqc_netgate.frame import HEADER, MAGIC
from pqc_netgate.pcap import frames_per_message


def _ip(src, ip_id, frag_off, mf, payload):
    flags = (0x2000 if mf else 0) | (frag_off // 8)
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), ip_id, flags, 64, 17, 0,
                      bytes(map(int, src.split("."))), bytes([10, 200, 1, 2]))
    return b"\x00" * 12 + b"\x08\x00" + hdr + payload


def test_pcap_counts_fragments(tmp_path):
    def first(seq, dport=47000):
        body = HEADER.pack(MAGIC, 0xB2, 0) + struct.pack("!Q", seq) + b"\x00" * 40
        return struct.pack("!HHHH", 40000, dport, 0, 0) + body

    pkts = [
        _ip("10.200.1.1", 100, 0, False, first(0)),          # seq 0: 1 frame
        _ip("10.200.1.1", 101, 0, True, first(1)),           # seq 1: 3 frames
        _ip("10.200.1.1", 101, 488, True, b"x" * 64),
        _ip("10.200.1.1", 101, 976, False, b"x" * 64),
        _ip("10.200.1.1", 102, 488, False, b"x" * 64),       # orphan (first frag lost)
        _ip("10.200.1.2", 103, 0, False, first(9)),          # wrong source: ignored
    ]
    out = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    for p in pkts:
        out += struct.pack("<IIII", 0, 0, len(p), len(p)) + p
    f = tmp_path / "t.pcap"
    f.write_bytes(out)
    r = frames_per_message(f, "10.200.1.1", 47000)
    assert r["per_seq"][0]["frames"] == 1 and r["per_seq"][1]["frames"] == 3
    assert r["orphan_frames"] == 1 and r["total_frames"] == 5


def test_loopback_dry_run_real_udp(tmp_path):
    """Real crypto + real UDP on 127.0.0.1, all three modes. No netem/pcap -> HOLD(NO_WIRE_EVIDENCE)."""
    rc = suite.main(["--dry-run", "--profile", "satcom_geo", "--n", "40", "--interval-ms", "5",
                     "--out", str(tmp_path)])
    rep = json.loads((tmp_path / "determinism-verdict.json").read_text())
    assert rc == 3 and rep["verdict"] == "HOLD" and rep["environment"]["dry_run"] is True
    by = {m["mode"]: m for m in rep["modes"]}
    assert set(by) == {"classical_ed25519", "naive_hybrid_mldsa65", "pqc_kem_bootstrap_mac"}
    for name, r in by.items():
        m = r["metrics"]
        assert "NO_WIRE_EVIDENCE" in r["failure_codes"]
        assert m["wire"]["max_frames_per_msg"] is None
        assert m["n_delivered"] == 40 and m["state"]["order_preserved"]
        assert m["sign_us"]["n"] == 40 and m["verify_us"]["n"] == 40
    assert by["naive_hybrid_mldsa65"]["metrics"]["datagram_bytes"] == 4 + 64 + 3373
    assert by["classical_ed25519"]["metrics"]["datagram_bytes"] == 4 + 64 + 64
    hs = by["pqc_kem_bootstrap_mac"]["metrics"]["handshake"]
    assert hs["client_hello_bytes"] == 32 + 1184 + 3373 and hs["server_hello_bytes"] == 32 + 1088 + 3373
