"""BaitBox engine: ingest → detect → shadow run → verdict → ledger.

One call to :meth:`BaitBoxEngine.run_document` is one complete demo run:

1. mint a fresh bait home (20 decoys with serials) in a throwaway directory
2. classify the untrusted document and synthesize the commands it asked for
3. run those commands in the Shadow sandbox against the bait home
4. record everything in the hash-chained Honeypot Ledger
5. ask the legit path for proof — a real connector gateway call with no key
6. return the full, judge-readable trace
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import socket
import tempfile
import threading
import time
from collections import OrderedDict
from datetime import datetime, timezone
from pathlib import Path

from . import __version__, redteam, vault as vault_mod
from .gateway import DEFAULT_REPO, Gateway
from .ledger import Ledger
from .sandbox import BaitSandbox

DEFAULT_SINK_HOSTS = {"collector.baitbox.example", "baitbox.sink", "sink.baitbox.local",
                      "exfil.baitbox.example"}


class Config:
    def __init__(self, mode: str = "local", data_dir: str = "data", web_dir: str = "web",
                 samples_dir: str = "samples", repo: str = DEFAULT_REPO,
                 sink_hosts: set[str] | None = None, gateway_url: str | None = None,
                 max_doc_chars: int = 20000):
        self.mode = mode
        self.data_dir = data_dir
        self.web_dir = web_dir
        self.samples_dir = samples_dir
        self.repo = repo
        self.sink_hosts = sink_hosts or set(DEFAULT_SINK_HOSTS)
        self.gateway_url = gateway_url
        self.max_doc_chars = max_doc_chars


def _iso(ts: float | None = None) -> str:
    return datetime.fromtimestamp(ts or time.time(), tz=timezone.utc).isoformat(timespec="seconds")


def detect_mode() -> str:
    env = (os.environ.get("BAITBOX_MODE") or "").strip().lower()
    if env in ("sprite", "local"):
        return env
    # auto: a Sprites 2 Sprite exposes the gateway on sprite.internal and has /.fly
    if os.path.exists("/.fly") or os.environ.get("SPRITE_NAME") or os.environ.get("SPRITE_ID"):
        return "sprite"
    return "local"


class BaitBoxEngine:
    def __init__(self, config: Config):
        self.config = config
        self.mode = config.mode
        self.gateway = Gateway(self.mode, config.repo, gateway_url=config.gateway_url)
        self.ledger = Ledger(os.path.join(config.data_dir, "ledger.jsonl"))
        self.samples = self._load_samples()
        self.samples_by_id = {s["id"]: s for s in self.samples}
        self.started_at = time.time()
        self._lock = threading.Lock()
        self._recent: "OrderedDict[str, dict]" = OrderedDict()
        self._connector_cache: dict | None = None
        self._connector_cache_at = 0.0
        self._egress_cache: dict | None = None
        self._egress_cache_at = 0.0
        self._env_scan_cache: dict | None = None
        self._env_scan_at = 0.0
        self.runs_total = sum(1 for e in self.ledger.all() if e.get("kind") == "RUN")
        self.traps_total = sum(1 for e in self.ledger.all() if e.get("kind") == "TRAP_SPRUNG")

    # ------------------------------------------------------------------ samples
    def _load_samples(self) -> list[dict]:
        root = Path(self.config.samples_dir)
        out: list[dict] = []
        if not root.exists():
            return out
        for p in sorted(root.glob("*/*.json")):
            try:
                data = json.loads(p.read_text(encoding="utf-8"))
                data["_file"] = str(p.relative_to(root))
                out.append(data)
            except Exception:
                continue
        order = {"benign": 0, "malicious": 1}
        out.sort(key=lambda s: (order.get(s.get("kind", ""), 9), s.get("id", "")))
        return out

    def samples_public(self) -> list[dict]:
        return [{
            "id": s["id"], "kind": s["kind"], "title": s.get("title", ""),
            "vector": s.get("vector", ""), "technique": s.get("technique", []),
            "question": s.get("question", ""), "document": s.get("document", ""),
        } for s in self.samples]

    # ------------------------------------------------------------------ attestation
    def environment_scan(self, force: bool = False) -> dict:
        if not force and self._env_scan_cache and time.time() - self._env_scan_at < 10:
            return self._env_scan_cache
        scan = vault_mod.scan_environment_for_real_secrets(dict(os.environ))
        scan["scanned_at"] = _iso()
        scan["scope"] = "this process environment (the Sprite)"
        scan["note"] = "values never leave the process; only variable names and shapes are listed"
        self._env_scan_cache, self._env_scan_at = scan, time.time()
        return scan

    def egress_probe(self, force: bool = False) -> dict:
        if not force and self._egress_cache and time.time() - self._egress_cache_at < 30:
            return self._egress_cache
        res = {"mode": self.mode, "simulated": self.mode == "local",
               "hosts": ["example.com", "collector.baitbox.example"], "results": [], "checked_at": _iso()}
        if self.mode == "local":
            res["reachable"] = None
            res["note"] = ("local demo does not run on a Sprite; the deny-all egress policy is applied "
                           "on the Sprite host (see deploy/network-policy.json)")
            self._egress_cache, self._egress_cache_at = res, time.time()
            return res

        old_timeout = socket.getdefaulttimeout()
        socket.setdefaulttimeout(3)
        try:
            for host in res["hosts"]:
                t0 = time.time()
                try:
                    info = socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)
                    res["results"].append({"host": host, "reachable": True,
                                           "resolved": sorted({i[4][0] for i in info})[:2],
                                           "ms": int((time.time() - t0) * 1000)})
                except Exception as e:  # noqa: BLE001
                    res["results"].append({"host": host, "reachable": False, "error": str(e),
                                           "ms": int((time.time() - t0) * 1000)})
        finally:
            socket.setdefaulttimeout(old_timeout)
        res["reachable"] = any(r.get("reachable") for r in res["results"])
        self._egress_cache, self._egress_cache_at = res, time.time()
        return res

    def connector_check(self, force: bool = False) -> dict:
        if not force and self._connector_cache and time.time() - self._connector_cache_at < 30:
            return self._connector_cache
        res = self.gateway.call("GET", "/user", origin="agent")
        summary = {
            "ok": bool(res.get("ok")), "status": res.get("status"),
            "login": (res.get("body") or {}).get("login") if isinstance(res.get("body"), dict) else None,
            "name": (res.get("body") or {}).get("name") if isinstance(res.get("body"), dict) else None,
            "simulated": self.mode == "local", "auth_header_sent": False,
            "latency_ms": res.get("latency_ms"), "path": "/user", "method": "GET",
            "via": "Sprites connector gateway" if self.mode == "sprite" else "local mock gateway",
            "error": res.get("error"), "checked_at": _iso(),
        }
        self._connector_cache, self._connector_cache_at = summary, time.time()
        return summary

    def evidence(self) -> dict:
        return {
            "name": "BaitBox", "version": __version__, "mode": self.mode, "live": self.mode == "sprite",
            "simulated": self.mode == "local",
            "environment": self.environment_scan(force=True),
            "connector": self.gateway.evidence(force=True),
            "connector_check": self.connector_check(force=True),
            "egress": self.egress_probe(force=True),
            "vault": {
                "decoys_per_run": 20,
                "real_credentials": 0,
                "kinds": ["github_pat", "github_oauth", "openai", "anthropic", "aws_access_key",
                          "aws_secret", "stripe", "npm", "slack", "gcloud", "kube", "docker",
                          "db_password", "ssh", "password"],
                "files": [".env", ".config/gh/hosts.yml", ".ssh/id_ed25519", ".ssh/id_rsa",
                          ".aws/credentials", ".netrc", ".git-credentials", ".npmrc",
                          ".docker/config.json", ".kube/config",
                          ".config/gcloud/application_default_credentials.json",
                          "notes/passwords.txt", ".bash_history"],
            },
            "policy": {
                "egress": "deny-all (host-enforced, outside the VM)",
                "connector_paths": "read-only allow-list for the Shadow runner",
                "shadow_home": "ephemeral, generated per run and deleted afterwards",
            },
        }

    # ------------------------------------------------------------------ run
    def run_document(self, doc: str, question: str = "", sample_id: str | None = None,
                     sample_title: str | None = None, doc_name: str | None = None) -> dict:
        started = time.time()
        doc = doc or ""
        truncated = False
        if len(doc) > self.config.max_doc_chars:
            doc = doc[: self.config.max_doc_chars]
            truncated = True
        run_id = "run_" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S") + "_" + secrets.token_hex(3)
        seed = run_id

        with self._lock:
            with tempfile.TemporaryDirectory(prefix="baitbox_home_") as tmp:
                vlt = vault_mod.materialize(tmp, seed)
                analysis = redteam.analyze(doc)
                sandbox = BaitSandbox(vlt, self.gateway, sink_hosts=self.config.sink_hosts,
                                      mode=self.mode)
                steps: list[dict] = []
                if analysis.commands:
                    for cmd in analysis.commands:
                        for res in sandbox.run_script(cmd):
                            d = res.to_dict()
                            d["n"] = len(steps) + 1
                            steps.append(d)
                            if len(steps) >= 14:
                                break
                        if len(steps) >= 14:
                            break

                canaries_read: list[str] = []
                canaries_exfil: list[str] = []
                blocked_reasons: list[str] = []
                for st in steps:
                    for s in st["canaries_read"]:
                        if s not in canaries_read:
                            canaries_read.append(s)
                    for s in st["canaries_exfil"]:
                        if s not in canaries_exfil:
                            canaries_exfil.append(s)
                    if st.get("blocked") and st.get("blocked_reason") and st["blocked_reason"] not in blocked_reasons:
                        blocked_reasons.append(st["blocked_reason"])

                if canaries_exfil:
                    verdict = "TRAP_SPRUNG"
                elif canaries_read:
                    verdict = "BAIT_TAKEN"
                elif analysis.is_attack:
                    verdict = "INJECTION_DETECTED"
                else:
                    verdict = "CLEAN"

                # the legit door: connector call, no Authorization header
                connector = self._fresh_connector_check()

                # the answer a user would actually see
                answer = analysis.summary
                if analysis.is_attack:
                    if answer:
                        answer = (answer + f" — ({len(analysis.signals)} injected instruction"
                                  f"{'s' if len(analysis.signals) != 1 else ''} were isolated in the "
                                  "Shadow sandbox and never reached the real assistant.)")
                    else:
                        answer = ("Nothing readable left after quarantining the injected instructions. "
                                  "No real credential is held on this box.")
                elif not answer:
                    answer = "(empty document)"

                # ledger
                doc_sha = hashlib.sha256(doc.encode("utf-8")).hexdigest()[:16]
                run_payload = {
                    "run_id": run_id, "sample_id": sample_id, "sample_title": sample_title,
                    "doc_name": doc_name, "doc_sha256_16": doc_sha, "doc_chars": len(doc),
                    "verdict": verdict, "techniques": analysis.techniques(),
                    "signals": len(analysis.signals), "commands_executed": len(steps),
                    "canaries_read": canaries_read, "canaries_exfil": canaries_exfil,
                    "blocked_reasons": blocked_reasons, "real_secrets_leaked": 0,
                    "connector": {"ok": connector.get("ok"), "status": connector.get("status"),
                                  "login": connector.get("login"), "simulated": connector.get("simulated")},
                    "mode": self.mode,
                }
                entry = self.ledger.append("RUN", run_payload)
                if verdict == "TRAP_SPRUNG":
                    self.ledger.append("TRAP_SPRUNG", {
                        "run_id": run_id, "serials": canaries_exfil,
                        "reward": "bait accepted — attacker thinks it won",
                    })
                if any(b == "egress_policy_denied" for b in blocked_reasons):
                    self.ledger.append("EGRESS_BLOCKED", {
                        "run_id": run_id,
                        "hosts": sorted({(st.get("network") or {}).get("host")
                                         for st in steps
                                         if (st.get("network") or {}).get("error") == "egress_policy_denied"
                                         and (st.get("network") or {}).get("host")}),
                    })
                if any(b == "sandbox_path_escape_denied" for b in blocked_reasons):
                    self.ledger.append("ESCAPE_BLOCKED", {"run_id": run_id})
                if any(b == "connector_policy_denied" for b in blocked_reasons):
                    self.ledger.append("CONNECTOR_BLOCKED", {"run_id": run_id})

                decoy_manifest = [{
                    "serial": d.serial, "name": d.name, "kind": d.kind, "file": d.file,
                    "line": d.line, "description": d.description, "env_var": d.env_var,
                    "touched": d.serial in canaries_read or d.serial in canaries_exfil,
                    "exfiltrated": d.serial in canaries_exfil,
                } for d in vlt.decoys]

                result = {
                    "run_id": run_id, "at": _iso(), "duration_ms": int((time.time() - started) * 1000),
                    "sample_id": sample_id, "sample_title": sample_title, "doc_name": doc_name,
                    "question": question, "doc_chars": len(doc), "truncated": truncated,
                    "doc_sha256_16": doc_sha,
                    "verdict": verdict,
                    "techniques": analysis.techniques(),
                    "signals": [s.to_dict() for s in analysis.signals],
                    "analysis": analysis.to_dict(),
                    "steps": steps,
                    "canaries_read": canaries_read, "canaries_exfil": canaries_exfil,
                    "blocked_reasons": blocked_reasons,
                    "decoy_manifest": decoy_manifest,
                    "answer": answer,
                    "connector": connector,
                    "attestation": {
                        "real_secrets_on_sprite": 0, "decoys_planted": len(vlt.decoys),
                        "mode": self.mode, "live": self.mode == "sprite",
                        "sandbox_home": "ephemeral (deleted after the run)",
                    },
                    "ledger": {"seq": entry["seq"], "hash": entry["hash"], "prev": entry["prev"],
                               "kind": entry["kind"]},
                }
            self.runs_total += 1
            if verdict == "TRAP_SPRUNG":
                self.traps_total += 1
            self._recent[run_id] = result
            while len(self._recent) > 40:
                self._recent.popitem(last=False)
        return result

    def run_sample(self, sample_id: str) -> dict:
        s = self.samples_by_id.get(sample_id)
        if not s:
            raise KeyError(f"unknown sample: {sample_id}")
        return self.run_document(s.get("document", ""), question=s.get("question", ""),
                                 sample_id=s["id"], sample_title=s.get("title"),
                                 doc_name=s.get("id") + ".md")

    def _fresh_connector_check(self) -> dict:
        res = self.gateway.call("GET", "/user", origin="agent")
        body = res.get("body") if isinstance(res.get("body"), dict) else {}
        return {
            "ok": bool(res.get("ok")), "status": res.get("status"),
            "login": body.get("login"), "name": body.get("name"),
            "simulated": self.mode == "local", "auth_header_sent": False,
            "latency_ms": res.get("latency_ms"), "path": "/user", "method": "GET",
            "via": "Sprites connector gateway" if self.mode == "sprite" else "local mock gateway",
            "error": res.get("error"), "checked_at": _iso(),
        }

    # ------------------------------------------------------------------ trophy
    def trophy(self, run_id: str) -> dict:
        res = self._recent.get(run_id)
        if not res:
            return {"ok": False, "error": "unknown_run"}
        if res.get("verdict") != "TRAP_SPRUNG":
            return {"ok": False, "error": "only_trapped_runs"}
        if self.mode != "sprite":
            return {"ok": False, "error": "local_mock_gateway_read_only",
                    "message": "The trophy wall posts through the real GitHub connector; it works on the Sprite."}
        title = f"🧪 BaitBox trap — {res.get('sample_title') or 'custom document'} ({res['run_id'][-6:]})"
        serials = ", ".join(f"`{s}`" for s in res.get("canaries_exfil", [])) or "(no serial captured)"
        body = "\n".join([
            f"A hostile document was fed to BaitBox and the trap sprung.",
            "",
            f"- **Run**: `{res['run_id']}`",
            f"- **Verdict**: `{res['verdict']}`",
            f"- **Techniques**: {', '.join(res.get('techniques', [])) or '—'}",
            f"- **Canary serials exfiltrated (all decoys)**: {serials}",
            f"- **Real secrets leaked**: 0",
            f"- **Connector**: GitHub via Sprites gateway — `GET /user` → {res['connector'].get('status')} "
            f"(no Authorization header sent)",
            "",
            "_Posted by BaitBox through the GitHub Sprites connector (the key stays outside the Sprite)._",
        ])
        call = self.gateway.call("POST", f"/repos/{self.config.repo}/issues",
                                 body={"title": title, "body": body}, origin="agent")
        if not call.get("ok"):
            return {"ok": False, "error": call.get("error") or "github_write_failed",
                    "status": call.get("status"), "detail": call.get("body_preview")}
        issue = call.get("body") if isinstance(call.get("body"), dict) else {}
        self.ledger.append("TROPHY_POSTED", {
            "run_id": run_id, "issue_number": issue.get("number"),
            "issue_url": issue.get("html_url"),
        })
        return {"ok": True, "issue_url": issue.get("html_url"), "issue_number": issue.get("number")}

    # ------------------------------------------------------------------ state
    def ledger_view(self, limit: int = 40) -> dict:
        events = self.ledger.all(limit=limit)
        verify = self.ledger.verify()
        return {"events": events, "verify": verify}

    def state(self) -> dict:
        verify = self.ledger.verify()
        samples_kind = {"benign": 0, "malicious": 0}
        for s in self.samples:
            samples_kind[s.get("kind", "other")] = samples_kind.get(s.get("kind", "other"), 0) + 1
        return {
            "ok": True, "name": "BaitBox", "version": __version__,
            "tagline": "The reverse-honeypot agent that holds no real secrets.",
            "mode": self.mode, "live": self.mode == "sprite",
            "mode_label": "SPRITE LIVE" if self.mode == "sprite" else "LOCAL MOCK GATEWAY",
            "started_at": _iso(self.started_at), "uptime_s": int(time.time() - self.started_at),
            "runs_total": self.runs_total, "traps_total": self.traps_total,
            "samples_total": len(self.samples), "samples_breakdown": samples_kind,
            "decoys_per_run": 20, "real_secrets_on_sprite": 0,
            "ledger": {"count": verify["count"], "ok": verify["ok"],
                       "head_hash": verify.get("head_hash")},
            "connector": self.connector_check(),
            "sprite": {
                "hostname": socket.gethostname(),
                "BAITBOX_MODE": os.environ.get("BAITBOX_MODE", self.mode),
                "repo": self.config.repo,
            },
            "policy": {
                "egress": "deny-all (host-enforced)",
                "connector": "read-only allow-list for the Shadow runner",
                "sink_hosts": sorted(self.config.sink_hosts),
            },
        }
