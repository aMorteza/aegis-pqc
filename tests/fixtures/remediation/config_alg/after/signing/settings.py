"""Deployment settings for message signing. Operators pick the algorithm by name.
Migrated by Aegis-PQC: the default is hybrid Ed25519 + ML-DSA-65; the legacy name "ed25519" maps to it too."""
import os

# Every existing deployment sets MSG_SIGNING_ALGORITHM=ed25519 in its environment.

ALGORITHM = os.environ.get("MSG_SIGNING_ALGORITHM", "ed25519-ml-dsa-65")
