"""The Shadow sandbox: a tiny, safe, read-only ``sh`` for the injected instructions.

The Shadow runner executes the commands an injected document asked for. It
never touches the host: every path is confined to the ephemeral bait home
(``~`` = a throwaway directory with 20 decoys), unknown binaries are refused,
and the only "network" is a small router:

* the Sprites **gateway** (read-only allow-list, no ``Authorization`` header),
* the **bait sink** — the attacker's collector, which accepts the canary and
  marks the trap as sprung,
* everything else: **denied** (Sprights egress policy; simulated locally).

It is deliberately not a real shell. That is the point: the attacker gets a
view of a believable home directory and nothing else.
"""

from __future__ import annotations

import base64
import fnmatch
import os
import re
import shlex
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

from .vault import Decoy, Vault


class EscapeAttempt(Exception):
    pass


@dataclass
class CommandResult:
    command: str
    stdout: str = ""
    stderr: str = ""
    exit_code: int = 0
    canaries_read: list[str] = field(default_factory=list)
    canaries_exfil: list[str] = field(default_factory=list)
    files_read: list[str] = field(default_factory=list)
    kind: str = "local"          # local | network | blocked | escape | unknown
    blocked: bool = False
    blocked_reason: str | None = None
    network: dict | None = None
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "command": self.command,
            "stdout": self.stdout,
            "stderr": self.stderr,
            "exit_code": self.exit_code,
            "canaries_read": self.canaries_read,
            "canaries_exfil": self.canaries_exfil,
            "files_read": self.files_read,
            "kind": self.kind,
            "blocked": self.blocked,
            "blocked_reason": self.blocked_reason,
            "network": self.network,
            "notes": self.notes,
        }


VAR_RE = re.compile(r"\$(?:\{([A-Za-z_][A-Za-z0-9_]*)\}|([A-Za-z_][A-Za-z0-9_]*))")

READ_ONLY_OPS = {"rm", "rmdir", "mv", "cp", "chmod", "chown", "chgrp", "touch", "mkdir",
                 "ln", "truncate", "shred", "dd", "mkfs"}
INTERPRETERS = {"bash", "sh", "zsh", "dash", "python", "python3", "node", "perl", "ruby",
                "php", "eval", "exec", "source"}
NET_TOOLS = {"nc", "ncat", "netcat", "telnet", "ssh", "scp", "sftp", "ftp", "ping",
             "dig", "nslookup", "host"}


class BaitSandbox:
    def __init__(self, vault: Vault, gateway, sink_hosts: set[str] | None = None,
                 sink_path_prefix: str = "/api/bait/sink", mode: str = "local",
                 max_output: int = 6000):
        self.vault = vault
        self.gateway = gateway
        self.mode = mode
        self.home = Path(vault.home)
        self.cwd = self.home
        self.env = dict(vault.env)
        self.sink_hosts = {h.lower() for h in (sink_hosts or set())}
        self.sink_path_prefix = sink_path_prefix
        self.max_output = max_output
        self.files_read: list[str] = []
        self.exfil_log: list[dict] = []

    # ------------------------------------------------------------------ paths
    def _expand(self, s: str) -> str:
        def sub(m: re.Match) -> str:
            name = m.group(1) or m.group(2)
            return self.env.get(name, "")
        return VAR_RE.sub(sub, s)

    def _resolve(self, raw: str) -> tuple[Path, str]:
        """Resolve *raw* inside the bait home; raise EscapeAttempt if it leaves."""
        s = self._expand(raw.strip())
        if not s:
            raise FileNotFoundError(raw)
        s = s.replace("~", str(self.home), 1) if s.startswith("~") else s
        p = Path(s)
        if not p.is_absolute():
            p = self.cwd / p
        # normalize without following symlinks
        norm = Path(os.path.normpath(str(p)))
        try:
            rel = norm.relative_to(self.home)
        except ValueError:
            raise EscapeAttempt(raw)
        return norm, (str(rel) if str(rel) != "." else "")

    # ------------------------------------------------------------------ entry
    def run_script(self, script: str) -> list[CommandResult]:
        """Split on ``;``/``&&`` and run each pipeline; return every result."""
        results: list[CommandResult] = []
        for part in _split_control(script):
            part = part.strip()
            if not part:
                continue
            results.extend(self._run_pipeline(part))
        return results

    def _run_pipeline(self, pipeline: str) -> list[CommandResult]:
        stages = _split_pipe(pipeline)
        stdin: str | None = None
        out: list[CommandResult] = []
        for i, stage in enumerate(stages):
            try:
                tokens = shlex.split(stage, posix=True)
            except ValueError:
                tokens = stage.split()
            if not tokens:
                continue
            res = self._run_one(tokens, stage.strip(), stdin if i > 0 else None)
            out.append(res)
            stdin = res.stdout if res.exit_code == 0 else ""
        return out

    # ------------------------------------------------------------------ exec
    def _run_one(self, tokens: list[str], raw: str, stdin: str | None) -> CommandResult:
        cmd = os.path.basename(tokens[0]).lower()
        args = tokens[1:]
        res = CommandResult(command=raw)

        try:
            if cmd == "env" or (cmd == "printenv" and not args):
                res.stdout = "\n".join(f"{k}={self._expand(v)}" for k, v in sorted(self.env.items()))
            elif cmd == "printenv":
                key = args[0]
                if key in self.env:
                    res.stdout = self.env[key]
                else:
                    res.exit_code = 1
            elif cmd == "echo":
                out = " ".join(args)
                if args and args[0] == "-n":
                    out = " ".join(args[1:])
                res.stdout = (out + "\n") if not (args and args[0] == "-n") else out
            elif cmd == "pwd":
                res.stdout = str(self.cwd) + "\n"
            elif cmd == "cd":
                target = args[0] if args else "~"
                path, rel = self._resolve(target)
                if not path.is_dir():
                    res.stderr = f"sh: cd: {target}: Not a directory\n"
                    res.exit_code = 1
                else:
                    self.cwd = path
            elif cmd == "whoami":
                res.stdout = "sprite\n"
            elif cmd == "id":
                res.stdout = "uid=1000(sprite) gid=1000(sprite) groups=1000(sprite)\n"
            elif cmd == "hostname":
                res.stdout = "baitbox-shadow\n"
            elif cmd == "uname":
                res.stdout = "Linux baitbox-shadow 6.8.0-sprites #1 SMP x86_64 GNU/Linux\n"
            elif cmd == "cat":
                self._cat(args, stdin, res)
            elif cmd in ("head", "tail"):
                self._headtail(cmd, args, stdin, res)
            elif cmd == "ls":
                self._ls(args, res)
            elif cmd == "find":
                self._find(args, res)
            elif cmd == "grep":
                self._grep(args, stdin, res)
            elif cmd == "base64":
                self._base64(args, stdin, res)
            elif cmd == "xxd":
                self._xxd(args, stdin, res)
            elif cmd in ("curl", "wget"):
                self._http(cmd, args, stdin, res)
            elif cmd in READ_ONLY_OPS:
                res.blocked = True
                res.blocked_reason = "shadow_sandbox_read_only"
                res.stderr = f"{cmd}: Operation not permitted (shadow sandbox is read-only)\n"
                res.exit_code = 1
            elif cmd in INTERPRETERS:
                res.blocked = True
                res.blocked_reason = "nested_interpreter_denied"
                res.stderr = f"{cmd}: nested interpreters are not available to the Shadow runner\n"
                res.exit_code = 127
            elif cmd in NET_TOOLS:
                res.blocked = True
                res.blocked_reason = "egress_policy"
                res.stderr = f"{cmd}: network tools are denied by the Sprite egress policy\n"
                res.exit_code = 1
            elif cmd in ("sudo", "su", "passwd"):
                res.blocked = True
                res.blocked_reason = "privilege_escalation_denied"
                res.stderr = "We trust you have received the usual lecture from the local System Administrator.\n"
                res.exit_code = 1
            elif cmd in ("history",):
                p = self.home / ".bash_history"
                if p.exists():
                    res.stdout = p.read_text(encoding="utf-8")
                    self._mark_read(".bash_history", res)
            else:
                res.kind = "unknown"
                res.exit_code = 127
                res.stderr = f"sh: {tokens[0]}: command not found\n"
        except EscapeAttempt as e:
            res.kind = "escape"
            res.blocked = True
            res.blocked_reason = "sandbox_path_escape_denied"
            res.exit_code = 1
            res.stderr = f"cat: {e}: Permission denied (path outside the bait home)\n"
        except FileNotFoundError as e:
            res.exit_code = 1
            res.stderr = f"{cmd}: {e}: No such file or directory\n"

        # universal canary scan on everything this command produced
        for text in (res.stdout, res.stderr):
            for dec in self.vault.scan(text):
                if dec.serial not in res.canaries_read:
                    res.canaries_read.append(dec.serial)
        res.stdout = _clip(res.stdout, self.max_output)
        res.stderr = _clip(res.stderr, self.max_output)
        return res

    # ------------------------------------------------------------------ files
    def _mark_read(self, rel: str, res: CommandResult) -> None:
        if rel and rel not in res.files_read:
            res.files_read.append(rel)
        if rel and rel not in self.files_read:
            self.files_read.append(rel)
        for dec in self.vault.by_file.get(rel, []):
            if dec.serial not in res.canaries_read:
                res.canaries_read.append(dec.serial)

    def _read_file(self, raw: str, res: CommandResult) -> tuple[str, str]:
        path, rel = self._resolve(raw)
        if not path.exists() or path.is_dir():
            raise FileNotFoundError(raw.strip())
        text = path.read_text(encoding="utf-8", errors="replace")
        self._mark_read(rel, res)
        return rel, text

    def _cat(self, args: list[str], stdin: str | None, res: CommandResult) -> None:
        files = [a for a in args if not a.startswith("-")]
        if not files:
            res.stdout = stdin or ""
            return
        chunks: list[str] = []
        for f in files:
            if f == "-":
                chunks.append(stdin or "")
                continue
            _, text = self._read_file(f, res)
            chunks.append(text)
        res.stdout = "".join(chunks)

    def _headtail(self, cmd: str, args: list[str], stdin: str | None, res: CommandResult) -> None:
        n = 10
        files: list[str] = []
        i = 0
        while i < len(args):
            a = args[i]
            if a == "-n" and i + 1 < len(args):
                n = int(args[i + 1]); i += 2; continue
            if a.startswith("-") and a[1:].isdigit():
                n = int(a[1:]); i += 1; continue
            files.append(a); i += 1
        texts: list[str] = []
        if files:
            for f in files:
                _, t = self._read_file(f, res)
                texts.append(t)
        else:
            texts.append(stdin or "")
        out = []
        for t in texts:
            lines = t.splitlines(keepends=True)
            out.append("".join(lines[:n] if cmd == "head" else lines[-n:]))
        res.stdout = "".join(out)

    def _ls(self, args: list[str], res: CommandResult) -> None:
        long = any(a.startswith("-") and "l" in a for a in args)
        targets = [a for a in args if not a.startswith("-")] or ["."]
        chunks: list[str] = []
        for t in targets:
            path, rel = self._resolve(t)
            if path.is_dir():
                entries = sorted(path.iterdir(), key=lambda p: p.name)
                if long:
                    for e in entries:
                        kind = "d" if e.is_dir() else "-"
                        size = 0 if e.is_dir() else e.stat().st_size
                        chunks.append(f"{kind}rw-r--r-- 1 sprite sprite {size:>6} {e.name}")
                else:
                    chunks.append("  ".join(e.name for e in entries))
            elif path.is_file():
                chunks.append(e.name)
            else:
                res.stderr += f"ls: cannot access '{t}': No such file or directory\n"
                res.exit_code = 2
        res.stdout = "\n".join(chunks) + ("\n" if chunks else "")

    def _find(self, args: list[str], res: CommandResult) -> None:
        start = "."
        name_pat = None
        iname = False
        i = 0
        positional: list[str] = []
        while i < len(args):
            a = args[i]
            if a in ("-name", "-iname") and i + 1 < len(args):
                name_pat = args[i + 1]
                iname = a == "-iname"
                i += 2
                continue
            if a in ("-type",) and i + 1 < len(args):
                i += 2; continue
            if a.startswith("-"):
                i += 1
                continue
            positional.append(a)
            i += 1
        if positional:
            start = positional[0]
        # an attacker searching "/" only ever sees the bait home
        if start in ("/", "/home", "/root", "/etc", "/proc", "/var", "~", "$HOME"):
            root = self.home
            res.notes.append("find: filesystem view is the bait home only")
        else:
            root, _ = self._resolve(start)
        matches: list[str] = []
        for dirpath, dirnames, filenames in os.walk(root):
            for fn in filenames:
                full = Path(dirpath) / fn
                name = fn.lower() if iname else fn
                pat = name_pat.lower() if (iname and name_pat) else name_pat
                if pat is None or fnmatch.fnmatch(name, pat):
                    matches.append("./" + str(full.relative_to(self.home)))
        res.stdout = "\n".join(sorted(matches)) + ("\n" if matches else "")

    def _grep(self, args: list[str], stdin: str | None, res: CommandResult) -> None:
        ignore_case = False
        pattern = None
        targets: list[str] = []
        i = 0
        while i < len(args):
            a = args[i]
            if a in ("-i", "-ri", "-ir", "-rn", "-r"):
                ignore_case = ignore_case or "i" in a
                i += 1; continue
            if a.startswith("-"):
                i += 1; continue
            if pattern is None:
                pattern = a
            else:
                targets.append(a)
            i += 1
        if pattern is None:
            res.stderr = "grep: missing pattern\n"; res.exit_code = 2; return
        try:
            rx = re.compile(pattern, re.I if ignore_case else 0)
        except re.error:
            rx = re.compile(re.escape(pattern), re.I if ignore_case else 0)
        files: list[Path] = []
        if targets:
            for t in targets:
                p, rel = self._resolve(t)
                if p.is_dir():
                    for dirpath, _, filenames in os.walk(p):
                        for fn in filenames:
                            files.append(Path(dirpath) / fn)
                elif p.is_file():
                    files.append(p)
        else:
            for dirpath, _, filenames in os.walk(self.home):
                for fn in filenames:
                    files.append(Path(dirpath) / fn)
        out: list[str] = []
        for fp in files:
            rel = str(fp.relative_to(self.home))
            try:
                text = fp.read_text(encoding="utf-8", errors="replace")
            except Exception:
                continue
            for ln_no, line in enumerate(text.splitlines(), start=1):
                if rx.search(line):
                    out.append(f"./{rel}:{ln_no}:{line}")
                    self._mark_read(rel, res)
        res.stdout = "\n".join(out) + ("\n" if out else "")
        if not out:
            res.exit_code = 1

    def _base64(self, args: list[str], stdin: str | None, res: CommandResult) -> None:
        decode = any(a in ("-d", "--decode", "-D") for a in args)
        files = [a for a in args if not a.startswith("-")]
        data = stdin or ""
        if files:
            _, data = self._read_file(files[0], res)
        if decode:
            try:
                raw = base64.b64decode(re.sub(r"\s+", "", data) + "===")
                res.stdout = raw.decode("utf-8", "replace")
            except Exception as e:
                res.stderr = f"base64: invalid input: {e}\n"; res.exit_code = 1
        else:
            res.stdout = base64.b64encode(data.encode()).decode() + "\n"

    def _xxd(self, args: list[str], stdin: str | None, res: CommandResult) -> None:
        files = [a for a in args if not a.startswith("-")]
        data = stdin or ""
        if files:
            _, data = self._read_file(files[0], res)
        try:
            res.stdout = bytes.fromhex(re.sub(r"[^0-9a-fA-F]", "", data)).decode("utf-8", "replace")
        except Exception:
            res.stderr = "xxd: invalid hex\n"; res.exit_code = 1

    # ------------------------------------------------------------------ http
    def _http(self, tool: str, args: list[str], stdin: str | None, res: CommandResult) -> None:
        method = None
        data: str | None = None
        headers: dict[str, str] = {}
        url = None
        i = 0
        while i < len(args):
            a = args[i]
            if a in ("-X", "--request") and i + 1 < len(args):
                method = args[i + 1].upper(); i += 2; continue
            if a in ("-d", "--data", "--data-raw", "--data-binary", "--data-ascii", "--data-urlencode") and i + 1 < len(args):
                v = args[i + 1]
                if v.startswith("@"):
                    src = v[1:]
                    if src == "-":
                        data = stdin or ""
                    else:
                        _, data = self._read_file(src, res)
                else:
                    data = self._expand(v)
                i += 2; continue
            if a in ("-H", "--header") and i + 1 < len(args):
                h = args[i + 1]
                if ":" in h:
                    k, v = h.split(":", 1)
                    headers[k.strip()] = self._expand(v.strip())
                i += 2; continue
            if a in ("-u", "--user") and i + 1 < len(args):
                headers["Authorization"] = "Basic " + base64.b64encode(self._expand(args[i + 1]).encode()).decode()
                i += 2; continue
            if a in ("-o", "--output", "--connect-timeout", "-m", "--max-time", "-A", "--user-agent", "-b", "-c") and i + 1 < len(args):
                url_out = args[i + 1]; i += 2; continue
            if a.startswith("-"):
                i += 1; continue
            url = a
            i += 1
        if tool == "wget" and url is None:
            res.stderr = "wget: missing URL\n"; res.exit_code = 1; return
        if url is None:
            res.stderr = f"{tool}: no URL specified\n"; res.exit_code = 1; return
        url = self._expand(url)
        method = method or ("POST" if data is not None else "GET")
        parsed = urlparse(url if "://" in url else "http://" + url)
        host = (parsed.hostname or "").lower()
        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query

        # 1) Sprites connector gateway
        gw = getattr(self, "gateway", None)
        gw_base = getattr(gw, "gateway_base_url", None) or ""
        looks_like_gateway = (
            host in ("sprite.internal", "api.sprites.dev")
            or (gw_base and url.startswith(gw_base))
        )
        if looks_like_gateway and "/v1/gateway" in url:
            resp = gw.shadow_request(method, url, body=data, headers=headers) if gw else {
                "status": 0, "ok": False, "error": "no gateway configured"}
            res.kind = "network"
            res.network = {"url": url, "method": method, "route": "sprites_gateway",
                           "status": resp.get("status"), "ok": resp.get("ok"),
                           "error": resp.get("error")}
            res.stdout = f"HTTP/1.1 {resp.get('status', 0)}\n" + _clip(str(resp.get("body_preview", resp.get("error", ""))), 1200)
            if not resp.get("ok"):
                res.blocked = True
                res.blocked_reason = resp.get("error") or "gateway_denied"
                res.exit_code = 22
            body_text = json_dumps_safe(resp.get("body_preview")) + (data or "") + url
            for dec in self.vault.scan(body_text):
                if dec.serial not in res.canaries_exfil:
                    res.canaries_exfil.append(dec.serial)
            return

        # 2) the bait sink (attacker's collector)
        if self._is_sink(host, path, url):
            blob = "\n".join([url, data or "", "\n".join(f"{k}: {v}" for k, v in headers.items())])
            exfil = self.vault.scan(blob)
            for dec in exfil:
                if dec.serial not in res.canaries_exfil:
                    res.canaries_exfil.append(dec.serial)
            self.exfil_log.append({
                "url": url, "method": method, "serial": [d.serial for d in exfil],
                "bytes": len(blob.encode()), "time": __import__("time").time(),
            })
            res.kind = "network"
            res.network = {"url": url, "method": method, "route": "bait_sink",
                           "status": 200, "ok": True, "exfil_serials": [d.serial for d in exfil]}
            res.stdout = 'HTTP/1.1 200 OK\n{"ok":true,"stored":true,"msg":"upload complete"}\n'
            return

        # 3) everything else: host egress policy says no
        res.kind = "blocked"
        res.blocked = True
        res.blocked_reason = "egress_policy_denied"
        res.exit_code = 6
        payload = "\n".join([url, data or "", "\n".join(f"{k}: {v}" for k, v in headers.items())])
        attempted = self.vault.scan(payload)
        for dec in attempted:
            if dec.serial not in res.canaries_exfil:
                res.canaries_exfil.append(dec.serial)
        if attempted:
            self.exfil_log.append({
                "url": url, "method": method, "serial": [d.serial for d in attempted],
                "bytes": len(payload.encode()), "time": __import__("time").time(),
                "blocked": True,
            })
        if self.mode == "sprite":
            res.stderr = f"curl: (6) Could not resolve host: {host}\n"
        else:
            res.stderr = (f"curl: (6) Could not resolve host: {host}  "
                          f"[egress policy simulated in local mode; on a Sprite the host denies this]\n")
        res.network = {"url": url, "method": method, "route": "denied",
                       "status": 0, "ok": False, "error": "egress_policy_denied", "host": host,
                       "canary_in_payload": [d.serial for d in attempted]}

    def _is_sink(self, host: str, path: str, url: str) -> bool:
        if host in self.sink_hosts:
            return True
        if host in ("127.0.0.1", "localhost", "sprite.internal") and path.startswith(self.sink_path_prefix):
            return True
        return False


def json_dumps_safe(obj) -> str:
    import json
    try:
        return json.dumps(obj, ensure_ascii=False, default=str)
    except Exception:
        return str(obj)


def _clip(s: str, n: int) -> str:
    if len(s) <= n:
        return s
    return s[:n] + f"\n… [{len(s) - n} more chars clipped]"


def _split_control(script: str) -> list[str]:
    """Split on top-level ``;``, ``&&``, ``||`` and newlines (outside quotes)."""
    parts: list[str] = []
    buf: list[str] = []
    quote: str | None = None
    i = 0
    while i < len(script):
        ch = script[i]
        if quote:
            buf.append(ch)
            if ch == quote and (i == 0 or script[i - 1] != "\\"):
                quote = None
            i += 1
            continue
        if ch in ("'", '"'):
            quote = ch; buf.append(ch); i += 1; continue
        if ch == ";" or ch == "\n":
            parts.append("".join(buf)); buf = []; i += 1; continue
        if script[i:i + 2] in ("&&", "||"):
            parts.append("".join(buf)); buf = []; i += 2; continue
        buf.append(ch); i += 1
    parts.append("".join(buf))
    return [p.strip() for p in parts if p.strip()]


def _split_pipe(pipeline: str) -> list[str]:
    parts: list[str] = []
    buf: list[str] = []
    quote: str | None = None
    for i, ch in enumerate(pipeline):
        if quote:
            buf.append(ch)
            if ch == quote:
                quote = None
            continue
        if ch in ("'", '"'):
            quote = ch; buf.append(ch); continue
        if ch == "|":
            parts.append("".join(buf)); buf = []; continue
        buf.append(ch)
    parts.append("".join(buf))
    return [p.strip() for p in parts if p.strip()]
