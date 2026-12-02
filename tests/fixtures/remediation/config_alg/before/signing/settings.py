"""Deployment settings for message signing. Operators pick the algorithm by name."""
import os

ALGORITHM = os.environ.get("MSG_SIGNING_ALGORITHM", "ed25519")
