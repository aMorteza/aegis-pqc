"""64-byte deterministic telemetry/command frame and wire envelope.

Frame layout (big-endian, exactly 64 bytes):
    seq_no          u64   8
    timestamp_ns    u64   8   (CLOCK_MONOTONIC at seal time)
    state_hash      32B  32   (hash chain over seq/payload; deterministic)
    command_payload 16B  16   (deterministic function of seq_no)

Datagram envelope:
    magic "PQ" (2) | mode_id (1) | flags (1) | frame (64) | auth (mode-specific)
"""
from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass

FRAME_SIZE = 64
MAGIC = b"PQ"
HEADER = struct.Struct("!2sBB")
HEADER_SIZE = HEADER.size  # 4
_FRAME = struct.Struct("!QQ32s16s")
assert _FRAME.size == FRAME_SIZE

GENESIS_STATE = hashlib.sha256(b"pqc-netgate/genesis/v1").digest()


@dataclass(frozen=True)
class Frame:
    seq_no: int
    timestamp_ns: int
    state_hash: bytes
    command_payload: bytes

    def pack(self) -> bytes:
        return _FRAME.pack(self.seq_no, self.timestamp_ns, self.state_hash, self.command_payload)

    @classmethod
    def unpack(cls, raw: bytes) -> "Frame":
        if len(raw) != FRAME_SIZE:
            raise ValueError(f"frame must be {FRAME_SIZE} bytes, got {len(raw)}")
        return cls(*_FRAME.unpack(raw))


def command_payload(seq_no: int) -> bytes:
    return hashlib.sha256(b"cmd" + seq_no.to_bytes(8, "big")).digest()[:16]


def next_state(prev: bytes, seq_no: int, payload: bytes) -> bytes:
    return hashlib.sha256(prev + seq_no.to_bytes(8, "big") + payload).digest()


def expected_state_chain(n: int) -> list[bytes]:
    """state_hash for seq 0..n-1; both ends derive it independently."""
    out, h = [], GENESIS_STATE
    for s in range(n):
        h = next_state(h, s, command_payload(s))
        out.append(h)
    return out


def make_frame(seq_no: int, state_hash: bytes, timestamp_ns: int) -> Frame:
    return Frame(seq_no, timestamp_ns, state_hash, command_payload(seq_no))
