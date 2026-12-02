"""Deployment settings for message signing. Operators pick the algorithm by name."""
import os

# Every existing deployment sets MSG_SIGNING_ALGORITHM=ed25519 in its environment.

ALGORITHM = os.environ.get("MSG_SIGNING_ALGORITHM", "ed25519")
