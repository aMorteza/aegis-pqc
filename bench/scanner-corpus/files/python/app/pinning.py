"""Certificate pinning for the upstream ledger API."""
from cryptography import x509

PINNED_CA_PEM = b"""\
-----BEGIN CERTIFICATE-----
MIIBczCB+6ADAgECAgEHMAoGCCqGSM49BAMDMBsxGTAXBgNVBAMMEHNldHRsZS1w
aW5uZWQtY2EwHhcNMjYwMTAxMDAwMDAwWhcNMzUxMjMwMDAwMDAwWjAbMRkwFwYD
VQQDDBBzZXR0bGUtcGlubmVkLWNhMHYwEAYHKoZIzj0CAQYFK4EEACIDYgAEs9wA
X9E/LBwHAGW34U+Vp+zgprfBvQF3NLcbTTZbmsQ6QHX2VXLNuKGGyXB6/YT3N9UP
0h4Pp0t+qrTa7UYkGYv6iBMMDkRUaOl7xthVZf9gg41P2EAe5FC3aeCEwpnEoxMw
ETAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49BAMDA2cAMGQCMFjaeiWDHx9voJrQ
q51y7IVxZGD//ZKwrOxAnqc0wjgc2DvN9QlWlvK8U4stAlcf3wIwMysF8txbL/H5
zocDf+mqrLCjJuSnr7pGFqMU9WZs+Dw3qO00XPNNQ7n/SaxzwvaS
-----END CERTIFICATE-----
"""


def pinned_ca() -> bytes:
    return PINNED_CA_PEM


def pinned_cert():
    return x509.load_pem_x509_certificate(PINNED_CA_PEM)
