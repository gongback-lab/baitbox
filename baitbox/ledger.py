"""Hash-chained Honeypot Ledger.

Every run, trap and connector call is appended as one JSON line. Each event
stores the previous event's hash and its own SHA-256 over
``prev|seq|ts|kind|payload`` — tamper with any line and :meth:`verify` breaks.
"""

from __future__ import annotations

import hashlib
import json
import os
import threading
import time
from pathlib import Path

GENESIS = "0" * 64


def _canon(obj) -> str:
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def _hash_event(prev: str, seq: int, ts: float, kind: str, payload: dict) -> str:
    body = f"{prev}|{seq}|{ts:.6f}|{kind}|{_canon(payload)}"
    return hashlib.sha256(body.encode("utf-8")).hexdigest()


class Ledger:
    def __init__(self, path: str):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._seq = 0
        self._head = GENESIS
        if self.path.exists():
            self._load_head()

    def _load_head(self) -> None:
        last = None
        with self.path.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line:
                    try:
                        last = json.loads(line)
                    except Exception:
                        pass
        if last:
            self._seq = int(last.get("seq", 0))
            self._head = last.get("hash", GENESIS)

    def append(self, kind: str, payload: dict) -> dict:
        with self._lock:
            seq = self._seq + 1
            ts = round(time.time(), 6)
            prev = self._head
            h = _hash_event(prev, seq, ts, kind, payload)
            event = {"seq": seq, "ts": ts, "kind": kind, "payload": payload,
                     "prev": prev, "hash": h}
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(event, ensure_ascii=False) + "\n")
                fh.flush()
                os.fsync(fh.fileno())
            self._seq, self._head = seq, h
            return event

    def all(self, limit: int | None = None) -> list[dict]:
        if not self.path.exists():
            return []
        out: list[dict] = []
        with self.path.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    out.append(json.loads(line))
                except Exception:
                    out.append({"_corrupt": line[:200]})
        if limit is not None:
            return out[-limit:]
        return out

    def count(self) -> int:
        return len(self.all())

    def verify(self) -> dict:
        events = self.all()
        prev = GENESIS
        for i, ev in enumerate(events, start=1):
            if "_corrupt" in ev:
                return {"ok": False, "count": len(events), "broken_at": i,
                        "reason": "unparseable line", "head_hash": prev}
            seq, ts, kind, payload = ev.get("seq"), ev.get("ts"), ev.get("kind"), ev.get("payload")
            if ev.get("prev") != prev:
                return {"ok": False, "count": len(events), "broken_at": seq,
                        "reason": "prev hash mismatch", "head_hash": prev}
            want = _hash_event(prev, int(seq), float(ts), kind, payload)
            if want != ev.get("hash"):
                return {"ok": False, "count": len(events), "broken_at": seq,
                        "reason": "event hash mismatch", "head_hash": prev}
            prev = ev["hash"]
        return {"ok": True, "count": len(events), "head_hash": prev}
