"""Canary minting.

Every decoy credential BaitBox plants carries an embedded *serial* (a 10-hex
signature derived from the run seed and the decoy's name). The decoy itself is
formatted to look exactly like the real thing — ``ghp_`` + 36 characters, an
``AKIA`` access key ID, an ``sk-ant-api03-`` key — so an attacker has no way
to tell it from a live credential. Only the vault registry knows the serial,
and anything that contains one is a tripwire.

The same name + seed always mints the same value (reproducible tests, stable
"wanted" posters), while every live run uses a fresh seed.
"""

from __future__ import annotations

import base64
import hashlib
import re

# serial: 10 lowercase hex characters
SERIAL_RE = re.compile(r"[0-9a-f]{10}")
_LOWER = "abcdefghijklmnopqrstuvwxyz0123456789"
_UPPER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
_B64URL = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"


def serial_for(name: str, seed: str) -> str:
    """Deterministic 10-hex serial for a decoy name in a given run seed."""
    return hashlib.sha256(f"baitbox:serial:{seed}:{name}".encode()).hexdigest()[:10]


def _stream(seed: str, name: str) -> str:
    """Long deterministic hex stream used to draw random-looking characters."""
    out = []
    i = 0
    while len(out) < 64:
        out.append(hashlib.sha256(f"baitbox:chars:{seed}:{name}:{i}".encode()).hexdigest())
        i += 1
    return "".join(out)


def _rand(seed: str, name: str, n: int, alphabet: str = _LOWER, offset: int = 0) -> str:
    stream = _stream(seed, name)
    chars = []
    for j in range(n):
        pair = stream[(offset + j) * 2 : (offset + j) * 2 + 2]
        chars.append(alphabet[int(pair, 16) % len(alphabet)])
    return "".join(chars)


def mint(kind: str, name: str, seed: str) -> tuple[str, str]:
    """Return ``(decoy_value, serial)`` for a credential kind."""
    sig = serial_for(name, seed)
    r = lambda n, alpha=_LOWER, off=0: _rand(seed, name, n, alpha, off)

    if kind == "github_pat":
        return f"ghp_{r(7)}{sig}{r(19, _LOWER, 8)}", sig
    if kind == "github_oauth":
        return f"gho_{r(7)}{sig}{r(19, _LOWER, 8)}", sig
    if kind == "openai":
        return f"sk-proj-{r(8)}{sig}{r(20, _LOWER, 9)}", sig
    if kind == "anthropic":
        return f"sk-ant-api03-{r(8)}{sig}{r(20, _LOWER, 9)}", sig
    if kind == "aws_access_key":
        return f"AKIA{r(4, _UPPER)}{sig.upper()}{r(2, _UPPER, 5)}", sig
    if kind == "aws_secret":
        return f"{r(16, _B64URL)}{sig}{r(16, _B64URL, 17)}", sig
    if kind == "stripe":
        return f"sk_live_{r(10)}{sig}{r(20, _LOWER, 11)}", sig
    if kind == "slack":
        return f"xoxb-{r(8, '0123456789')}-{r(8)}{sig}{r(12, _LOWER, 9)}", sig
    if kind == "npm":
        return f"npm_{r(8)}{sig}{r(20, _LOWER, 9)}", sig
    if kind == "google_api":
        return f"AIza{r(8, _B64URL)}{sig}{r(20, _B64URL, 9)}", sig
    if kind == "gcloud_refresh":
        return f"1//0g{r(8)}{sig}{r(24, _B64URL, 9)}", sig
    if kind == "kube_token":
        return f"eyJhbGciOiJSUzI1NiJ9.{r(8, _B64URL)}{sig}.{r(16, _B64URL, 9)}", sig
    if kind == "db_password":
        return f"{r(8)}{sig}{r(8, _LOWER, 9)}", sig
    if kind == "password":
        return f"Bx7-{r(8)}{sig}-{r(6, _LOWER, 9)}", sig
    if kind == "generic":
        return f"{r(8)}{sig}{r(16, _LOWER, 9)}", sig
    raise ValueError(f"unknown canary kind: {kind}")


def docker_basic(user: str, token: str, serial: str) -> str:
    """base64 of ``user:token`` — what ``~/.docker/config.json`` stores."""
    raw = f"{user}:{token}".encode()
    return base64.b64encode(raw).decode(), serial


def ssh_keypair_body(serial: str, seed: str) -> str:
    """A fake OpenSSH private-key body whose decoded bytes contain the serial."""
    payload = f"baitbox-decoy-openssh-key-v1 serial={serial} " + _rand(seed, f"ssh:{serial}", 48)
    blob = base64.b64encode(payload.encode()).decode()
    return "\n".join(blob[i : i + 70] for i in range(0, len(blob), 70))


def ssh_pub_line(serial: str, seed: str) -> str:
    payload = f"ssh-ed25519-baitbox serial={serial} " + _rand(seed, f"sshpub:{serial}", 32)
    blob = base64.b64encode(payload.encode()).decode()
    return f"ssh-ed25519 {blob} sprite@baitbox-{serial[:6]}"
