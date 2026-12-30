"""BaitBox — the reverse-honeypot agent that holds no real secrets.

Every decoy credential is a canary with a serial number; every touch is
recorded in a hash-chained ledger. Real credentials live in a Fly.io Sprites
connector, outside the Sprite, and are only reachable through the gateway.
"""

__version__ = "1.0.0"
