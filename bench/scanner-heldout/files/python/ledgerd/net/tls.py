import socket
import ssl

import OpenSSL.crypto as ossl_crypto
from cryptography import x509
from cryptography.x509.oid import NameOID

SERVER_CERT = "/etc/ledgerd/tls/server.crt"
SERVER_KEY = "/etc/ledgerd/tls/server.key"


def server_context() -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(SERVER_CERT, SERVER_KEY)
    return ctx


def client_context(ca_file: str) -> ssl.SSLContext:
    return ssl.create_default_context(cafile=ca_file)


def open_upstream(host: str, port: int, ca_file: str):
    raw = socket.create_connection((host, port), timeout=5)
    return client_context(ca_file).wrap_socket(raw, server_hostname=host)


def peer_common_name(pem: bytes) -> str:
    cert = x509.load_pem_x509_certificate(pem)
    return cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value


def legacy_peer_serial(pem: bytes) -> int:
    return ossl_crypto.load_certificate(ossl_crypto.FILETYPE_PEM, pem).get_serial_number()


def describe_session(sock) -> str:
    # e.g. "TLSv1.3 / TLS_AES_256_GCM_SHA384"
    version, cipher = sock.version(), sock.cipher()[0]
    return f"{version} / {cipher}"
