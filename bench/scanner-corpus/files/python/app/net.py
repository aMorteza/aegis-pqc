import logging
import socket
import ssl

import tlsh
from cryptography import x509

log = logging.getLogger(__name__)
TLS_RETRY_LIMIT = 3


def client_context(ca_file: str) -> ssl.SSLContext:
    ctx = ssl.create_default_context(cafile=ca_file)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


def server_context(cert: str, key: str) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=cert, keyfile=key)
    return ctx


def open_secure(host: str, port: int, ctx: ssl.SSLContext):
    # mTLS is terminated at the sidecar; this only does client auth of the server.
    raw = socket.create_connection((host, port))
    conn = ctx.wrap_socket(raw, server_hostname=host)
    log.info("tls handshake with %s complete", host)
    return conn


def peer_subject(pem_bytes: bytes) -> str:
    cert = x509.load_pem_x509_certificate(pem_bytes)
    return cert.subject.rfc4514_string()


def similarity(sample_a: bytes, sample_b: bytes) -> int:
    return tlsh.diff(tlsh.hash(sample_a), tlsh.hash(sample_b))


def rtls_beacon_ids(site) -> list:
    return [b.id for b in site.rtls_beacons]
