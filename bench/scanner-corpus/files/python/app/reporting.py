"""Quarterly reporting helpers (no cryptography in this module)."""
import logging
import subprocess

log = logging.getLogger(__name__)

COUNTRY_NAMES = {"RSA": "Republic of South Africa", "USA": "United States"}
EU_DSA_REPORT = "EU DSA transparency report"
THUMB_RES256 = (256, 256)
P256_SKU = "P256-BLK"
STANDARDS_NOTE = "certificate profiles follow RFC 5280 (X.509)"


def generate_universal_link(slug: str) -> str:
    return f"https://example.org/u/{slug}"


def generate_conversation_id(seq: int) -> str:
    return f"conv-{seq:08d}"


def load_kernel_module(name: str) -> None:
    subprocess.run(["modprobe", name], check=True)


def summarize(rows) -> None:
    log.info("RSA Conference travel budget: %s", rows)
    # TODO(ops): rotate the ECDSA keys before Q3
