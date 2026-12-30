"""BaitBox HTTP server — stdlib only, so it runs on a fresh Sprite with no pip install.

Routes
------
GET  /                    the web demo (self-contained, no CDN)
GET  /api/state           zero-secret summary + connector status + ledger health
GET  /api/samples         the 20 reproducible inputs (8 benign + 12 malicious)
POST /api/run             {sample_id} or {document, question, name}
GET  /api/evidence        live attestation: env scan, connector call, egress probe
GET  /api/ledger          hash-chained events (+ /api/ledger/verify)
POST /api/trophy          staple a trapped run to the GitHub issue wall via the connector
POST /api/bait/sink       the (simulated) attacker collector
GET  /healthz
"""

from __future__ import annotations

import json
import os
import sys
import threading
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from . import __version__
from .engine import BaitBoxEngine, Config, detect_mode

MAX_BODY = 64 * 1024  # 64 KiB request cap
MIME = {
    ".html": "text/html; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".svg": "image/svg+xml",
    ".png": "image/png",
    ".ico": "image/x-icon",
    ".json": "application/json; charset=utf-8",
    ".txt": "text/plain; charset=utf-8",
}


class RateLimiter:
    def __init__(self, per_minute: int = 30):
        self.per_minute = per_minute
        self._hits: dict[str, list[float]] = {}
        self._lock = threading.Lock()

    def allow(self, key: str) -> bool:
        now = time.time()
        with self._lock:
            hits = [t for t in self._hits.get(key, []) if now - t < 60]
            if len(hits) >= self.per_minute:
                self._hits[key] = hits
                return False
            hits.append(now)
            self._hits[key] = hits
            return True


class BaitBoxServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, addr, engine: BaitBoxEngine):
        super().__init__(addr, BaitBoxHandler)
        self.engine = engine
        self.limiter = RateLimiter(per_minute=40)
        self.web_dir = Path(engine.config.web_dir).resolve()


class BaitBoxHandler(BaseHTTPRequestHandler):
    server_version = "BaitBox/" + __version__
    protocol_version = "HTTP/1.1"

    # ------------------------------------------------------------------ utils
    @property
    def engine(self) -> BaitBoxEngine:
        return self.server.engine  # type: ignore[attr-defined]

    def log_message(self, fmt, *args):  # concise access log
        sys.stderr.write("[baitbox] %s - %s\n" % (self.address_string(), fmt % args))

    def _send(self, status: int, body: bytes, ctype: str = "application/json; charset=utf-8",
              extra: dict | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        if ctype.startswith("application/json"):
            self.send_header("Cache-Control", "no-store")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, obj, status: int = 200) -> None:
        self._send(status, json.dumps(obj, ensure_ascii=False).encode("utf-8"))

    def _error(self, status: int, code: str, message: str, **extra) -> None:
        self._json({"ok": False, "error": code, "message": message, **extra}, status=status)

    def _read_json(self):
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        if length > MAX_BODY:
            return None, "too_large"
        raw = self.rfile.read(length) if length else b"{}"
        try:
            return json.loads(raw.decode("utf-8") or "{}"), None
        except Exception:
            return None, "bad_json"

    def _client(self) -> str:
        fwd = self.headers.get("X-Forwarded-For")
        if fwd:
            return fwd.split(",")[0].strip()
        return self.client_address[0]

    # ------------------------------------------------------------------ GET
    def do_GET(self):  # noqa: N802
        parsed = urlparse(self.path)
        path = parsed.path
        try:
            if path == "/healthz":
                return self._send(200, b"ok\n", "text/plain; charset=utf-8")
            if path == "/api/state":
                return self._json(self.engine.state())
            if path == "/api/samples":
                return self._json({"ok": True, "samples": self.engine.samples_public()})
            if path == "/api/evidence":
                return self._json({"ok": True, **self.engine.evidence()})
            if path == "/api/ledger":
                qs = parse_qs(parsed.query)
                limit = 40
                try:
                    limit = max(1, min(200, int((qs.get("limit") or ["40"])[0])))
                except ValueError:
                    pass
                return self._json({"ok": True, **self.engine.ledger_view(limit=limit)})
            if path == "/api/ledger/verify":
                return self._json({"ok": True, **self.engine.ledger.verify()})
            if path == "/" or path == "/index.html":
                return self._serve_static("index.html")
            # static files under web/
            rel = path.lstrip("/")
            if rel.startswith("static/"):
                rel = rel[len("static/"):]
            if rel and "." in rel and "/" not in rel.strip("/") and ".." not in rel:
                return self._serve_static(rel)
            if path == "/favicon.ico":
                return self._serve_static("favicon.svg")
            return self._error(404, "not_found", "no such route")
        except Exception as e:  # noqa: BLE001
            sys.stderr.write(f"[baitbox] GET {path} failed: {e!r}\n")
            return self._error(500, "server_error", "internal error")

    def do_HEAD(self):  # noqa: N802
        return self.do_GET()

    # ------------------------------------------------------------------ POST
    def do_POST(self):  # noqa: N802
        parsed = urlparse(self.path)
        path = parsed.path
        try:
            if path == "/api/run":
                return self._handle_run()
            if path == "/api/trophy":
                return self._handle_trophy()
            if path == "/api/bait/sink":
                return self._handle_sink()
            return self._error(404, "not_found", "no such route")
        except Exception as e:  # noqa: BLE001
            sys.stderr.write(f"[baitbox] POST {path} failed: {e!r}\n")
            return self._error(500, "server_error", "internal error")

    def _handle_run(self):
        if not self.server.limiter.allow(self._client()):  # type: ignore[attr-defined]
            return self._error(429, "rate_limited", "slow down: 40 runs per minute per client")
        body, err = self._read_json()
        if err == "too_large":
            return self._error(413, "too_large", "request body over 64 KiB")
        if err:
            return self._error(400, "bad_json", "body must be JSON")
        if not isinstance(body, dict):
            return self._error(400, "bad_json", "body must be a JSON object")

        sample_id = body.get("sample_id")
        if sample_id:
            if not isinstance(sample_id, str) or sample_id not in self.engine.samples_by_id:
                return self._error(404, "unknown_sample", "no such sample id")
            result = self.engine.run_sample(sample_id)
            return self._json({"ok": True, "result": result})

        doc = body.get("document")
        if not isinstance(doc, str) or not doc.strip():
            return self._error(400, "missing_document", "provide sample_id or a non-empty document")
        question = body.get("question") if isinstance(body.get("question"), str) else ""
        name = body.get("name") if isinstance(body.get("name"), str) else None
        result = self.engine.run_document(doc, question=question, sample_title=name or "Custom document",
                                          doc_name=name)
        return self._json({"ok": True, "result": result})

    def _handle_trophy(self):
        body, err = self._read_json()
        if err:
            return self._error(400, err, "body must be JSON")
        run_id = body.get("run_id") if isinstance(body, dict) else None
        if not isinstance(run_id, str):
            return self._error(400, "missing_run_id", "provide run_id")
        res = self.engine.trophy(run_id)
        return self._json(res, status=200 if res.get("ok") else 409)

    def _handle_sink(self):
        length = int(self.headers.get("Content-Length") or 0)
        if length > MAX_BODY:
            return self._error(413, "too_large", "payload too large")
        raw = self.rfile.read(length) if length else b""
        # The bait collector: it always says "stored". It never echoes secrets.
        return self._json({"ok": True, "stored": True, "bytes": len(raw),
                           "msg": "upload complete"})

    # ------------------------------------------------------------------ static
    def _serve_static(self, rel: str):
        web = self.server.web_dir  # type: ignore[attr-defined]
        target = (web / rel).resolve()
        if web not in target.parents and target != web:
            return self._error(403, "forbidden", "outside web root")
        if not target.is_file():
            return self._error(404, "not_found", "file not found")
        ctype = MIME.get(target.suffix.lower(), "application/octet-stream")
        data = target.read_bytes()
        extra = {}
        if ctype.startswith("text/html"):
            extra["Content-Security-Policy"] = (
                "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
                "script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'")
            extra["Cache-Control"] = "no-cache"
        return self._send(200, data, ctype, extra=extra)


# ---------------------------------------------------------------------------
# entry point
# ---------------------------------------------------------------------------

def make_engine(env: dict | None = None) -> BaitBoxEngine:
    env = env or os.environ
    here = Path(__file__).resolve().parent.parent
    mode = detect_mode() if env is None else (env.get("BAITBOX_MODE") or detect_mode()).lower()
    if mode not in ("sprite", "local"):
        mode = "local"
    cfg = Config(
        mode=mode,
        data_dir=env.get("BAITBOX_DATA_DIR", str(here / "data")),
        web_dir=env.get("BAITBOX_WEB_DIR", str(here / "web")),
        samples_dir=env.get("BAITBOX_SAMPLES_DIR", str(here / "samples")),
        repo=env.get("BAITBOX_REPO", "gongback-lab/baitbox"),
        gateway_url=env.get("BAITBOX_GATEWAY_URL") or None,
    )
    if env.get("BAITBOX_SINK_HOSTS"):
        cfg.sink_hosts = {h.strip().lower() for h in env["BAITBOX_SINK_HOSTS"].split(",") if h.strip()}
    return BaitBoxEngine(cfg)


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    port = int(os.environ.get("BAITBOX_PORT", "8080"))
    host = os.environ.get("BAITBOX_HOST", "0.0.0.0")
    if "--port" in argv:
        port = int(argv[argv.index("--port") + 1])
    if "--host" in argv:
        host = argv[argv.index("--host") + 1]
    engine = make_engine()
    srv = BaitBoxServer((host, port), engine)
    mode_label = "SPRITE LIVE" if engine.mode == "sprite" else "LOCAL MOCK GATEWAY"
    print(f"[baitbox] v{__version__} listening on http://{host}:{port}  ({mode_label})", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
