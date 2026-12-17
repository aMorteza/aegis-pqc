"""Minimal pure-Python pcap reader: count real IP frames per message.

Reads a classic libpcap file (tcpdump -w), Ethernet (DLT 1) or Linux SLL (113).
Groups IPv4 UDP frames from the client by IP ID; the first fragment (offset 0)
carries the UDP header + our envelope, from which seq_no is read.
"""
from __future__ import annotations

import struct
from collections import defaultdict
from pathlib import Path

from .frame import HEADER_SIZE, MAGIC

_MAGICS = {0xA1B2C3D4: "<", 0xD4C3B2A1: ">", 0xA1B23C4D: "<", 0x4D3CB2A1: ">"}  # magic read as LE


def iter_packets(path: Path):
    data = Path(path).read_bytes()
    if len(data) < 24:
        return
    magic = struct.unpack("<I", data[:4])[0]
    if magic not in _MAGICS:
        raise ValueError("not a pcap file")
    e = _MAGICS[magic]
    linktype = struct.unpack(e + "I", data[20:24])[0]
    off = 24
    while off + 16 <= len(data):
        _, _, incl, orig = struct.unpack(e + "IIII", data[off:off + 16])
        off += 16
        yield linktype, data[off:off + incl], orig
        off += incl


def _ip_payload(linktype: int, pkt: bytes) -> bytes | None:
    if linktype == 1:  # Ethernet
        if len(pkt) < 14 or pkt[12:14] != b"\x08\x00":
            return None
        return pkt[14:]
    if linktype == 113:  # Linux cooked
        if len(pkt) < 16 or pkt[14:16] != b"\x08\x00":
            return None
        return pkt[16:]
    if linktype in (101, 12):  # raw IP
        return pkt
    return None


def frames_per_message(path: Path, src_ip: str, udp_dport: int) -> dict:
    src = bytes(int(x) for x in src_ip.split("."))
    by_id_frames: dict[int, int] = defaultdict(int)
    by_id_bytes: dict[int, int] = defaultdict(int)
    id_to_seq: dict[int, int] = {}
    total_frames = total_bytes = 0
    for lt, pkt, orig in iter_packets(path):
        ip = _ip_payload(lt, pkt)
        if ip is None or len(ip) < 20 or ip[0] >> 4 != 4 or ip[9] != 17 or ip[12:16] != src:
            continue
        ihl = (ip[0] & 0x0F) * 4
        ip_id = struct.unpack("!H", ip[4:6])[0]
        frag_off = struct.unpack("!H", ip[6:8])[0] & 0x1FFF
        if frag_off == 0:
            udp = ip[ihl:]
            if len(udp) < 8 or struct.unpack("!H", udp[2:4])[0] != udp_dport:
                continue
            body = udp[8:]
            if len(body) >= HEADER_SIZE + 8 and body[:2] == MAGIC:
                id_to_seq[ip_id] = struct.unpack("!Q", body[HEADER_SIZE:HEADER_SIZE + 8])[0]
        by_id_frames[ip_id] += 1
        by_id_bytes[ip_id] += orig
        total_frames += 1
        total_bytes += orig
    per_seq = {id_to_seq[i]: {"frames": by_id_frames[i], "bytes": by_id_bytes[i]} for i in id_to_seq}
    orphans = sum(f for i, f in by_id_frames.items() if i not in id_to_seq)
    return {"per_seq": per_seq, "orphan_frames": orphans, "total_frames": total_frames, "total_bytes": total_bytes}
