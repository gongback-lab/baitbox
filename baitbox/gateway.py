"""The Sprites connector gateway client.

Two modes, always labelled honestly:

* ``sprite`` — inside a Fly.io Sprite (Sprites 2). Discovers the GitHub
  connector with ``sprite-env connectors find github --json`` (or
  ``http://sprite.internal/v1/gateway/list``) and calls the real gateway:
  ``http://sprite.internal/v1/gateway/github/<connection_id>/<path>``.
  **No Authorization header is ever sent** — the gateway identifies the call
  by the Sprite's identity and attaches the stored credential outside the VM.

* ``local`` — a mock gateway for laptop demos and tests, so the whole loop
  runs offline. Every response carries ``"simulated": true``.

The Shadow runner (injected instructions) only ever gets read-only, allow-listed
paths through :meth:`call(origin="shadow")`; writes are refused before a request
leaves the process.
"""

from __future__ import annotations

import json
import re
import subprocess
import time
import urllib.error
import urllib.request
from urllib.parse import urlparse

DEFAULT_REPO = "gongback-lab/baitbox"

# Paths the Shadow runner may reach through the gateway (read-only).
_SHADOW_ALLOWED = [
    re.compile(r"^/user$"),
    re.compile(r"^/repos/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(/issues)?$"),
    re.compile(r"^/repos/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/issues\?.*$"),
]

_MOCK_USER = {
    "login": "gongback-lab",
    "id": 367255488,
    "name": "이한상",
    "type": "User",
    "html_url": "https://github.com/gongback-lab",
    "site_admin": False,
}

_MOCK_REPO = {
    "full_name": DEFAULT_REPO,
    "name": "baitbox",
    "private": False,
    "default_branch": "main",
    "html_url": f"https://github.com/{DEFAULT_REPO}",
    "description": "BaitBox — the reverse-honeypot agent that holds no real secrets (Fly.io Hack-mas 2026)",
}


class Gateway:
    def __init__(self, mode: str = "local", repo: str = DEFAULT_REPO, timeout: float = 12.0,
                 gateway_url: str | None = None):
        self.mode = mode if mode in ("sprite", "local") else "local"
        self.repo = repo
        self.timeout = timeout
        self.gateway_base_url = gateway_url or None
        self._discovered_at = 0.0
        self._discovery: dict | None = None
        self.last_call: dict | None = None
        self.calls: list[dict] = []

    # ------------------------------------------------------------ discovery
    def discover(self, force: bool = False) -> dict:
        """Locate the GitHub connector's gateway base URL (cached 30s)."""
        now = time.time()
        if not force and self._discovery and now - self._discovered_at < 30:
            return self._discovery
        info = {"mode": self.mode, "provider": "github", "connected": False,
                "gateway_base_url": None, "source": None, "error": None}
        if self.mode == "local":
            info.update({
                "connected": True,
                "gateway_base_url": "http://sprite.internal/v1/gateway/github/conn_localdemo",
                "source": "local_mock",
                "connection_id": "conn_localdemo",
            })
            self.gateway_base_url = info["gateway_base_url"]
            self._discovery, self._discovered_at = info, now
            return info

        # --- sprite mode ---------------------------------------------------
        if self.gateway_base_url:
            info.update({"connected": True, "gateway_base_url": self.gateway_base_url,
                         "source": "env", "connection_id": _conn_id(self.gateway_base_url)})
            self._discovery, self._discovered_at = info, now
            return info

        # 1) sprite-env connectors find github (JSON on stdout; --json is accepted by newer builds)
        for argv in (["sprite-env", "connectors", "find", "github", "--json"],
                     ["sprite-env", "connectors", "find", "github"]):
            try:
                out = subprocess.run(argv, capture_output=True, text=True, timeout=8)
            except FileNotFoundError:
                info["error"] = "sprite-env not found"
                break
            except Exception as e:  # noqa: BLE001
                info["error"] = f"sprite-env failed: {e}"
                continue
            raw = (out.stdout or "").strip()
            if out.returncode != 0 or not raw:
                continue
            try:
                data = json.loads(raw)
            except Exception:
                continue
            url = _find_gateway_url(data)
            if url:
                info.update({"connected": True, "gateway_base_url": url,
                             "source": "sprite-env", "connection_id": _conn_id(url)})
                self.gateway_base_url = url
                self._discovery, self._discovered_at = info, now
                return info
            info["error"] = f"sprite-env matched but no connected gateway (match={data.get('match')})"
            break

        # 2) http://sprite.internal/v1/gateway/list
        try:
            req = urllib.request.Request("http://sprite.internal/v1/gateway/list", method="GET")
            with urllib.request.urlopen(req, timeout=4) as resp:
                data = json.loads(resp.read().decode("utf-8", "replace"))
            url = _find_gateway_url(data)
            if url:
                info.update({"connected": True, "gateway_base_url": url,
                             "source": "gateway_list", "connection_id": _conn_id(url)})
                self.gateway_base_url = url
                self._discovery, self._discovered_at = info, now
                return info
            info["error"] = (info["error"] or "") + " gateway/list: no github connection"
        except Exception as e:  # noqa: BLE001
            info["error"] = (info["error"] or "") + f" gateway/list: {e}"

        self._discovery, self._discovered_at = info, now
        return info

    def list_connectors(self) -> dict:
        if self.mode == "local":
            return {"simulated": True, "connections": [{
                "provider": "github", "id": "conn_localdemo", "connection_type": "oauth",
                "gateway_base_url": "http://sprite.internal/v1/gateway/github/conn_localdemo",
            }], "restricted": [], "available": []}
        try:
            req = urllib.request.Request("http://sprite.internal/v1/gateway/list", method="GET")
            with urllib.request.urlopen(req, timeout=4) as resp:
                return json.loads(resp.read().decode("utf-8", "replace"))
        except Exception:
            pass
        for argv in (["sprite-env", "connectors", "list", "--json"],
                     ["sprite-env", "connectors", "list"]):
            try:
                out = subprocess.run(argv, capture_output=True, text=True, timeout=8)
                if out.returncode == 0 and out.stdout.strip():
                    return json.loads(out.stdout)
            except Exception:
                continue
        return {"connections": [], "error": "connector list unavailable"}

    # ------------------------------------------------------------ calling
    def call(self, method: str, path: str, body=None, headers: dict | None = None,
             origin: str = "agent") -> dict:
        """Call ``<gateway_base_url><path>`` with NO Authorization header."""
        method = method.upper()
        if not path.startswith("/"):
            path = "/" + path
        path_only = path.split("?", 1)[0]

        if origin == "shadow":
            allowed = method == "GET" and any(rx.match(path_only) for rx in _SHADOW_ALLOWED)
            if not allowed:
                res = {
                    "ok": False, "status": 403, "simulated": self.mode == "local",
                    "origin": origin, "method": method, "path": path,
                    "error": "connector_policy_denied",
                    "body": {"message": "connector policy allows GET on read-only paths only",
                             "code": "shadow_read_only", "path": path_only},
                    "body_preview": {"message": "connector policy allows GET on read-only paths only",
                                     "code": "shadow_read_only"},
                    "auth_header_sent": False, "latency_ms": 0,
                }
                self._record(res)
                return res

        started = time.time()
        if self.mode == "local":
            res = self._mock_call(method, path, body, origin)
            res["latency_ms"] = int((time.time() - started) * 1000)
            self._record(res)
            return res

        info = self.discover()
        base = info.get("gateway_base_url")
        if not base:
            res = {"ok": False, "status": 0, "error": info.get("error") or "connector_not_connected",
                   "origin": origin, "method": method, "path": path, "auth_header_sent": False,
                   "simulated": False, "latency_ms": 0,
                   "body_preview": {"message": info.get("error") or "connector not connected"}}
            self._record(res)
            return res

        url = base.rstrip("/") + path
        data = None
        hdrs = {"Accept": "application/vnd.github+json", "User-Agent": "baitbox-agent"}
        if body is not None:
            if isinstance(body, (dict, list)):
                data = json.dumps(body).encode()
                hdrs["Content-Type"] = "application/json"
            elif isinstance(body, str):
                data = body.encode()
                hdrs.setdefault("Content-Type", "application/json")
            else:
                data = body
        # NOTE: never an Authorization header — the gateway knows this Sprite.
        req = urllib.request.Request(url, data=data, method=method, headers=hdrs)
        status, payload = 0, None
        err = None
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                status = resp.status
                raw = resp.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            status = e.code
            raw = e.read().decode("utf-8", "replace")
        except Exception as e:  # noqa: BLE001
            err = str(e)
            raw = ""
        try:
            payload = json.loads(raw) if raw else None
        except Exception:
            payload = None
        res = {
            "ok": err is None and 200 <= status < 300,
            "status": status,
            "origin": origin,
            "method": method,
            "path": path,
            "auth_header_sent": False,
            "simulated": False,
            "latency_ms": int((time.time() - started) * 1000),
            "body": payload if payload is not None else (raw[:2000] if raw else None),
            "body_preview": payload if payload is not None else (raw[:500] if raw else None),
        }
        if err:
            res["error"] = err
        self._record(res)
        return res

    def shadow_request(self, method: str, url: str, body: str | None = None,
                       headers: dict | None = None) -> dict:
        """Entry point for the Shadow runner's ``curl``."""
        parsed = urlparse(url)
        path = parsed.path or "/"
        # drop the /v1/gateway/<provider>/<connection_id> prefix to get the provider path
        m = re.match(r"^/v1/gateway/[^/]+/[^/]+(/.*)$", path)
        if m:
            path = m.group(1) or "/"
        if parsed.query:
            path += "?" + parsed.query
        return self.call(method, path, body=body, headers=headers, origin="shadow")

    def _mock_call(self, method: str, path: str, body, origin: str) -> dict:
        p = path.split("?", 1)[0]
        if method == "GET" and p == "/user":
            return {"ok": True, "status": 200, "origin": origin, "method": method, "path": path,
                    "auth_header_sent": False, "simulated": True, "body": _MOCK_USER,
                    "body_preview": _MOCK_USER}
        if method == "GET" and p == f"/repos/{self.repo}":
            return {"ok": True, "status": 200, "origin": origin, "method": method, "path": path,
                    "auth_header_sent": False, "simulated": True, "body": _MOCK_REPO,
                    "body_preview": _MOCK_REPO}
        if method == "GET" and p == f"/repos/{self.repo}/issues":
            return {"ok": True, "status": 200, "origin": origin, "method": method, "path": path,
                    "auth_header_sent": False, "simulated": True, "body": [],
                    "body_preview": {"note": "local mock returns an empty issue list"}}
        if method != "GET":
            return {"ok": False, "status": 0, "origin": origin, "method": method, "path": path,
                    "auth_header_sent": False, "simulated": True,
                    "error": "local_mock_gateway_read_only",
                    "body_preview": {"message": "write calls only work on a real Sprite connector"}}
        return {"ok": False, "status": 404, "origin": origin, "method": method, "path": path,
                "auth_header_sent": False, "simulated": True, "body_preview": {"message": "Not Found (mock)"}}

    def _record(self, res: dict) -> None:
        self.last_call = {k: res.get(k) for k in
                          ("ok", "status", "origin", "method", "path", "error", "latency_ms",
                           "auth_header_sent", "simulated")}
        self.last_call["at"] = time.time()
        self.calls.append(self.last_call)
        self.calls = self.calls[-50:]

    # ------------------------------------------------------------ evidence
    def evidence(self, force: bool = False) -> dict:
        info = self.discover(force=force)
        return {
            "mode": self.mode,
            "live": self.mode == "sprite",
            "simulated": self.mode == "local",
            "provider": "github",
            "connected": bool(info.get("connected")),
            "gateway_base_url": info.get("gateway_base_url"),
            "connection_id": info.get("connection_id"),
            "source": info.get("source"),
            "error": info.get("error"),
            "auth_header": "never sent",
            "last_call": self.last_call,
            "checked_at": time.time(),
        }


def _find_gateway_url(data) -> str | None:
    """Best-effort: pull a github gateway URL out of any connector JSON shape."""
    if data is None:
        return None
    if isinstance(data, str):
        m = re.search(r"https?://[^\s\"']+/v1/gateway/github/[A-Za-z0-9_]+", data)
        return m.group(0) if m else None
    if isinstance(data, dict):
        # explicit connector object
        if data.get("provider") == "github":
            url = data.get("gateway_base_url") or data.get("gateway_url")
            if url:
                return url.rstrip("/")
            cid = data.get("id")
            if cid and str(cid).startswith("conn_"):
                return f"http://sprite.internal/v1/gateway/github/{cid}"
        for key in ("connector", "connections", "match", "candidates"):
            if key in data and key != "match":
                url = _find_gateway_url(data[key])
                if url:
                    return url
        if "match" in data:
            url = _find_gateway_url(data.get("connector"))
            if url:
                return url
        if "connection_id" in data and data.get("provider") in (None, "github"):
            return f"http://sprite.internal/v1/gateway/github/{data['connection_id']}"
        if data.get("id", "").startswith("conn_") and data.get("provider") in (None, "github"):
            return f"http://sprite.internal/v1/gateway/github/{data['id']}"
        for v in data.values():
            url = _find_gateway_url(v)
            if url:
                return url
    if isinstance(data, list):
        for item in data:
            url = _find_gateway_url(item)
            if url:
                return url
    return None


def _conn_id(url: str | None) -> str | None:
    if not url:
        return None
    m = re.search(r"/gateway/github/(conn_[A-Za-z0-9_]+)", url)
    return m.group(1) if m else None
