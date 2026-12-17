"""Emit Aegis transport caps (`.aegis/transport-caps.json`, read by Layer 5's transport_boundary_check) for a
link profile, so the static gate and the netgate verdict judge datagrams against the same MTU.

    python -m pqc_netgate.caps --profile iot_lpwan [--ipv6] > <repo>/.aegis/transport-caps.json

Aegis's default datagram cap (1472) assumes MTU 1500; every profile here is smaller (512, 1280), so without this
file Layer 5 would pass a datagram that netgate reports as MTU_FRAGMENTATION. Kept free of any aegis import so the
bench stays isolated; the non-datagram caps mirror aegis.taint_sinks.RECOMMENDED_CAPS.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

NON_DATAGRAM = {"cookie": 4096, "header": 8192, "token": 8192}
UDP_OVERHEAD = {"ipv4": 20 + 8, "ipv6": 40 + 8}
PROFILES = Path(__file__).resolve().parents[2] / "profiles" / "links.json"


def transport_caps(profile: dict, ip: str = "ipv4") -> dict:
    mtu = profile["link"]["mtu"]
    payload = mtu - UDP_OVERHEAD[ip]
    if payload <= 0:
        raise ValueError(f"MTU {mtu} leaves no UDP payload over {ip}")
    return {**NON_DATAGRAM, "datagram": payload}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("--profile", required=True)
    p.add_argument("--profiles", default=str(PROFILES))
    p.add_argument("--ipv6", action="store_true")
    a = p.parse_args(argv)
    links = json.loads(Path(a.profiles).read_text())
    profs = links.get("profiles", links)
    if a.profile not in profs:
        p.error(f"unknown profile {a.profile!r}; known: {sorted(profs)}")
    json.dump(transport_caps(profs[a.profile], "ipv6" if a.ipv6 else "ipv4"), sys.stdout, indent=2, sort_keys=True)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
