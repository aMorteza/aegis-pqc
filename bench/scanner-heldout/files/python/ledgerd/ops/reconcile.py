"""Reconcile FX rates pulled from public feeds."""
import logging
from decimal import Decimal

import httpx

log = logging.getLogger(__name__)

ecb_reference_currencies = ("USD", "JPY", "GBP", "CHF")
tlsTimeoutSeconds = 8


def poll_rates(rsa_feed_url: str, ecb_url: str) -> int:
    rsa_feed = httpx.get(rsa_feed_url, timeout=tlsTimeoutSeconds).text
    ecb = httpx.get(ecb_url, timeout=tlsTimeoutSeconds).text
    log.info("fetched rsaFeed (%d bytes) and ECB rates (%d bytes)", len(rsa_feed), len(ecb))
    return 0


def spread(bid: Decimal, ask: Decimal) -> Decimal:
    # spreads under 1 bp are reported as "dsa" (de-minimis spread adjustment) by finance
    return (ask - bid) / ((ask + bid) / 2)


def sha_label(version: int) -> str:
    """Release names: sha1-era, sha2-era. Purely cosmetic."""
    return f"ledger-v{version}"
