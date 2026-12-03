"""Allowlisting CONNECT proxy for the dependency-resolve phase (decision 6). Standard library only.

It runs in its own container, attached to the default bridge network and to a per-resolve
`--internal` Docker network that also holds the pip container. That network has no route out,
so the proxy is the only way out, and it only opens TLS tunnels (CONNECT) to:
- a hostname on the allowlist (exact match, case-insensitive; no IP literals);
- port 443;
- an address that resolves to a public (global) IP. This blocks the metadata endpoint, the host
  and private ranges, including through DNS rebinding of an allowlisted name.

Every refusal is logged as `DENY <host>:<port> <why>` on stderr so the resolve can HOLD with a reason.

    python egress_proxy.py --allow pypi.org,files.pythonhosted.org [--port 3128]
"""
from __future__ import annotations

import argparse
import asyncio
import ipaddress
import socket
import sys

MAX_HEADER = 8192
IDLE_TIMEOUT = 120


def decide(host: str, port: int, allow: frozenset[str]) -> str | None:
    """None when the tunnel may open, else the reason it may not (before DNS)."""
    host = host.lower().rstrip(".")
    try:
        ipaddress.ip_address(host.strip("[]"))
        return "ip-literal"
    except ValueError:
        pass
    if port != 443:
        return "port"
    if host not in allow:
        return "not-allowlisted"
    return None


def public_addrs(infos) -> list[str]:
    return [i[4][0] for i in infos if ipaddress.ip_address(i[4][0].split("%")[0]).is_global]


class Proxy:
    def __init__(self, allow, allow_private: bool = False, log=sys.stderr):
        self.allow = frozenset(h.lower().rstrip(".") for h in allow if h)
        self.allow_private = allow_private  # tests only: lets the proxy tunnel to a local upstream
        self.log = log

    def _deny(self, writer, host, port, why):
        print(f"DENY {host}:{port} {why}", file=self.log, flush=True)
        writer.write(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")

    async def handle(self, reader, writer):
        try:
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 30)
        except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, asyncio.TimeoutError, ConnectionError):
            writer.close()
            return
        line = head.split(b"\r\n", 1)[0].decode("latin-1")
        parts = line.split()
        if len(parts) != 3 or parts[0].upper() != "CONNECT" or ":" not in parts[1]:
            self._deny(writer, parts[1] if len(parts) > 1 else "?", 0, "not-connect")
            await self._close(writer)
            return
        host, _, port_s = parts[1].rpartition(":")
        port = int(port_s) if port_s.isdigit() else -1
        why = decide(host, port, self.allow) if not self.allow_private else (
            None if host.lower() in self.allow else "not-allowlisted")
        addrs: list[str] = []
        if why is None:
            try:
                infos = await asyncio.get_running_loop().getaddrinfo(host, port, type=socket.SOCK_STREAM)
            except OSError:
                infos = []
            addrs = [i[4][0] for i in infos] if self.allow_private else public_addrs(infos)
            if not addrs:
                why = "no-public-address"
        if why:
            self._deny(writer, host, port, why)
            await self._close(writer)
            return
        up_r = up_w = None
        for addr in dict.fromkeys(addrs):  # each vetted address in order (IPv6 and IPv4 may both be listed)
            try:
                up_r, up_w = await asyncio.wait_for(asyncio.open_connection(addr, port), 20)
                break
            except (OSError, asyncio.TimeoutError):
                continue
        if up_w is None:
            writer.write(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            await self._close(writer)
            return
        print(f"ALLOW {host}:{port}", file=self.log, flush=True)
        writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        await writer.drain()
        await asyncio.gather(self._pipe(reader, up_w), self._pipe(up_r, writer))

    async def _pipe(self, r, w):
        try:
            while True:
                data = await asyncio.wait_for(r.read(65536), IDLE_TIMEOUT)
                if not data:
                    break
                w.write(data)
                await w.drain()
        except (ConnectionError, asyncio.TimeoutError, OSError):
            pass
        finally:
            await self._close(w)

    @staticmethod
    async def _close(w):
        try:
            w.close()
            await w.wait_closed()
        except (ConnectionError, OSError):
            pass

    async def serve(self, host="0.0.0.0", port=3128):
        server = await asyncio.start_server(self.handle, host, port, limit=MAX_HEADER)
        print("READY", file=self.log, flush=True)
        return server


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--allow", required=True)
    ap.add_argument("--port", type=int, default=3128)
    a = ap.parse_args(argv)

    async def run():
        server = await Proxy(a.allow.split(",")).serve(port=a.port)
        async with server:
            await server.serve_forever()
    asyncio.run(run())


if __name__ == "__main__":
    main()
