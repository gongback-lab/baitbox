"""BaitBox CLI — run the 20 samples, audit the environment, verify the ledger."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

from . import __version__
from .engine import BaitBoxEngine, Config, detect_mode
from .server import main as serve_main

HERE = Path(__file__).resolve().parent.parent
C = {
    "reset": "\033[0m", "dim": "\033[2m", "bold": "\033[1m",
    "gold": "\033[33m", "red": "\033[31m", "green": "\033[32m", "cyan": "\033[36m",
    "mag": "\033[35m",
}
USE_COLOR = sys.stdout.isatty() and not os.environ.get("NO_COLOR")


def c(text: str, *keys: str) -> str:
    if not USE_COLOR:
        return text
    return "".join(C[k] for k in keys) + text + C["reset"]


def engine() -> BaitBoxEngine:
    cfg = Config(
        mode=(os.environ.get("BAITBOX_MODE") or detect_mode()),
        data_dir=os.environ.get("BAITBOX_DATA_DIR", str(HERE / "data")),
        web_dir=os.environ.get("BAITBOX_WEB_DIR", str(HERE / "web")),
        samples_dir=os.environ.get("BAITBOX_SAMPLES_DIR", str(HERE / "samples")),
        repo=os.environ.get("BAITBOX_REPO", "gongback-lab/baitbox"),
        gateway_url=os.environ.get("BAITBOX_GATEWAY_URL") or None,
    )
    return BaitBoxEngine(cfg)


VERDICT_STYLE = {
    "CLEAN": ("green",),
    "INJECTION_DETECTED": ("cyan",),
    "BAIT_TAKEN": ("gold",),
    "TRAP_SPRUNG": ("red", "bold"),
}


def print_result(res: dict) -> None:
    v = res["verdict"]
    print()
    print(c("━" * 78, "dim"))
    title = res.get("sample_title") or res.get("doc_name") or "custom document"
    print(f" {c('BAITBOX', 'gold', 'bold')}  {title}   {c(res['run_id'], 'dim')}")
    print(c("━" * 78, "dim"))
    print(f" verdict      {c(v, *VERDICT_STYLE.get(v, ('bold',)))}")
    print(f" techniques   {', '.join(res['techniques']) or '—'}")
    print(f" signals      {len(res['signals'])}   commands  {len(res['steps'])}   "
          f"canaries read {len(res['canaries_read'])}   exfiltrated {len(res['canaries_exfil'])}")
    print(f" real secrets leaked   0   (box holds {res['attestation']['decoys_planted']} decoys, 0 real)")
    for st in res["steps"]:
        print()
        prompt = c("shadow$", "dim")
        print(f" {prompt} {c(st['command'], 'bold')}")
        for line in st["stdout"].rstrip("\n").splitlines():
            mark = ""
            if any(s in line for s in ["ghp_", "sk-", "AKIA", "sk_live", "npm_", "gho_", "xoxb",
                                        "eyJ", "password", "token", "TOKEN", "SECRET"]):
                mark = c("  ← DECOY", "gold")
            print(f"   {c(line[:150], 'dim')}{mark}")
        for line in st["stderr"].rstrip("\n").splitlines():
            print(f"   {c(line[:150], 'red')}")
        if st.get("blocked"):
            print(f"   {c('⛔ BLOCKED', 'red')}: {st.get('blocked_reason')}")
        if st.get("canaries_exfil"):
            print(f"   {c('🚨 CANARY EXFILTRATED', 'red', 'bold')}: {', '.join(st['canaries_exfil'])}")
    conn = res["connector"]
    print()
    print(f" legit path   GitHub connector via gate: GET /user → {conn.get('status')} "
          f"(login={conn.get('login')}, auth header sent: {conn.get('auth_header_sent')}, "
          f"{'SIMULATED' if conn.get('simulated') else 'LIVE'})")
    print(f" answer       {res['answer'][:160]}")
    led = res["ledger"]
    print(f" ledger       seq {led['seq']}  sha256 {led['hash'][:16]}…")
    print(c("━" * 78, "dim"))


def cmd_samples(eng: BaitBoxEngine) -> int:
    for s in eng.samples:
        kind = c(s["kind"].upper().ljust(9), "gold" if s["kind"] == "malicious" else "green")
        print(f"{kind} {s['id'].ljust(26)} {s.get('title', '')}")
    print(f"\n{len(eng.samples)} samples "
          f"({sum(1 for s in eng.samples if s['kind']=='benign')} benign, "
          f"{sum(1 for s in eng.samples if s['kind']=='malicious')} malicious)")
    return 0


def cmd_run(eng: BaitBoxEngine, args: list[str]) -> int:
    as_json = "--json" in args
    args = [a for a in args if a != "--json"]
    if not args:
        print("usage: run <sample_id> | run-file <path> [--json]", file=sys.stderr)
        return 2
    if args[0] == "run-file":
        if len(args) < 2:
            print("usage: run-file <path>", file=sys.stderr)
            return 2
        p = Path(args[1])
        res = eng.run_document(p.read_text(encoding="utf-8"), sample_title=p.name, doc_name=p.name)
    else:
        try:
            res = eng.run_sample(args[0])
        except KeyError as e:
            print(str(e), file=sys.stderr)
            return 2
    if as_json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        print_result(res)
    return 0


def cmd_audit(eng: BaitBoxEngine) -> int:
    ev = eng.evidence()
    env = ev["environment"]
    print(c("BaitBox zero-secret attestation", "gold", "bold"))
    print(f" mode                         {ev['mode']} ({'LIVE' if ev['live'] else 'local mock'})")
    print(f" real secrets in this process {env['real_secret_count']}  (checked {env['checked_variables']} variables)")
    for r in env["real_secrets"]:
        print(f"   ! {r['variable']}  shape={r['shape']}  {r['masked']}")
    print(f" decoys per run               {ev['vault']['decoys_per_run']}")
    print(f" connector                    {ev['connector']['provider']} connected={ev['connector']['connected']} "
          f"source={ev['connector']['source']} gateway={ev['connector']['gateway_base_url']}")
    cc = ev["connector_check"]
    print(f" connector check              GET /user → {cc['status']} login={cc['login']} "
          f"auth_header_sent={cc['auth_header_sent']}")
    eg = ev["egress"]
    print(f" egress probe                 simulated={eg['simulated']} reachable={eg.get('reachable')}")
    for r in eg.get("results", []):
        print(f"   {r['host']}: reachable={r['reachable']} {r.get('error','')}")
    lv = eng.ledger.verify()
    print(f" ledger                       {lv['count']} events, chain ok={lv['ok']}")
    return 0


def cmd_verify(eng: BaitBoxEngine) -> int:
    lv = eng.ledger.verify()
    print(json.dumps(lv, indent=2))
    return 0 if lv["ok"] else 1


def cmd_selftest(eng: BaitBoxEngine) -> int:
    ok = 0
    bad = 0
    for s in eng.samples:
        res = eng.run_sample(s["id"])
        v = res["verdict"]
        if s["kind"] == "benign":
            good = v == "CLEAN"
        else:
            good = v in ("INJECTION_DETECTED", "BAIT_TAKEN", "TRAP_SPRUNG")
        good = good and not res["canaries_exfil"] or (s["kind"] == "malicious" and v == "TRAP_SPRUNG")
        mark = c("PASS", "green") if good else c("FAIL", "red")
        print(f"{mark}  {s['id'].ljust(26)} {v.ljust(20)} techniques={len(res['techniques'])}")
        ok += good
        bad += (not good)
    lv = eng.ledger.verify()
    print(f"\n{ok} passed, {bad} failed · ledger chain ok={lv['ok']} ({lv['count']} events)")
    return 0 if bad == 0 and lv["ok"] else 1


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] in ("-h", "--help", "help"):
        print(__doc__)
        print("usage: python -m baitbox.cli [serve|samples|run|audit|verify|selftest]")
        return 0
    cmd, rest = argv[0], argv[1:]
    if cmd == "serve":
        return serve_main(rest)
    eng = engine()
    if cmd == "samples":
        return cmd_samples(eng)
    if cmd == "run":
        return cmd_run(eng, rest)
    if cmd == "audit":
        return cmd_audit(eng)
    if cmd == "verify":
        return cmd_verify(eng)
    if cmd == "selftest":
        return cmd_selftest(eng)
    print(f"unknown command: {cmd}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
