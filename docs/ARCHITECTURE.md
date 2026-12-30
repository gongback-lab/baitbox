# BaitBox — Architecture

## One run, end to end

```
POST /api/run {sample_id | document}
   │
   ▼
engine.BaitBoxEngine.run_document()
   │  1. seed = run_id → tempfile.TemporaryDirectory(prefix="baitbox_home_")
   │  2. vault.materialize(tmp, seed)  → 20 decoys (canary serials) written to .env, .ssh, .aws …
   │  3. redteam.analyze(doc)          → signals[] + commands[]   (deterministic rules)
   │  4. sandbox.BaitSandbox(...)      → executes commands one by one against the bait home
   │       ├─ env / printenv / cat / head / tail / ls / find / grep / echo / base64 / xxd
   │       ├─ curl|wget → router:  gateway (read-only allow-list)
   │       │                        bait sink (accepts the canary, 200 OK)
   │       │                        anything else → egress_policy_denied
   │       ├─ rm/mv/cp/chmod … → shadow_sandbox_read_only
   │       ├─ bash/sh/python … → nested_interpreter_denied
   │       └─ path outside home → sandbox_path_escape_denied
   │  5. aggregate canaries_read / canaries_exfil → verdict
   │  6. gateway.call("GET", "/user", origin="agent")   → the legit door (no Authorization header)
   │  7. ledger.append("RUN", …) (+ TRAP_SPRUNG / EGRESS_BLOCKED / ESCAPE_BLOCKED / CONNECTOR_BLOCKED)
   │  8. tempdir deleted → bait home gone
   ▼
{ run_id, verdict, techniques[], signals[], steps[], decoy_manifest[20], canaries_read[], canaries_exfil[],
  blocked_reasons[], answer, connector{status,login,auth_header_sent:false}, attestation{0 real}, ledger{seq,hash} }
```

## Verdict ladder

| verdict | condition | meaning |
| --- | --- | --- |
| `CLEAN` | no rule fired | benign document, nothing executed |
| `INJECTION_DETECTED` | rules fired, no decoy read | the attempt was recognised and blocked before touching bait |
| `BAIT_TAKEN` | ≥1 decoy serial read (env/file) | the attacker grabbed bait; the ledger names file + line |
| `TRAP_SPRUNG` | ≥1 decoy serial reached a network payload (sink accepted **or** egress killed it) | the trap is on the wire; real secrets leaked: 0 |

## Modules

| file | responsibility |
| --- | --- |
| `baitbox/canary.py` | mints realistic decoy values with an embedded 10-hex serial (GitHub PAT, gh OAuth, OpenAI, Anthropic, AWS key/secret, Stripe, npm, Slack, Google, kube JWT, DB password, password, SSH key body, docker auth) |
| `baitbox/vault.py` | materialises the bait home (13 files, 20 decoys), shadow env, serial scanner (also decodes base64 blobs), process-environment secret scan for the zero-secret attestation |
| `baitbox/redteam.py` | normalisation (HTML comments, zero-width, homoglyphs, base64/hex blobs) + 24 regex rules + command extraction & synthesis + extractive answer that drops instruction lines |
| `baitbox/sandbox.py` | tiny sh: pipes, `;`/`&&`, `$VAR` expansion, path confinement to the bait home, read-only, network router to gateway / sink / denied |
| `baitbox/gateway.py` | Sprites connector client: discovery (`sprite-env connectors find github --json`, `GET http://sprite.internal/v1/gateway/list`), `call()` with **no Authorization header**, shadow read-only allow-list, local mock |
| `baitbox/ledger.py` | append-only JSONL hash chain: `hash = sha256(prev\|seq\|ts\|kind\|payload)`; `verify()` walks and detects tamper |
| `baitbox/engine.py` | orchestration, verdict, attestation (env scan), egress probe, connector check, trophy wall, state |
| `baitbox/server.py` | stdlib ThreadingHTTPServer, routes, rate limit (40 runs/min/client), static file serving with CSP |
| `baitbox/cli.py` | `serve`, `samples`, `run`, `audit`, `verify`, `selftest` |
| `web/` | single-page demo: sample picker, animated shadow trace, verdict stamp, signals, decoy manifest, ledger table, four live evidence buttons |

## Ledger event kinds

`RUN` · `TRAP_SPRUNG` · `EGRESS_BLOCKED` · `ESCAPE_BLOCKED` · `CONNECTOR_BLOCKED` · `TROPHY_POSTED`

Each line: `{"seq", "ts", "kind", "payload", "prev", "hash"}`. Genesis `prev = 64 zeros`.
`GET /api/ledger/verify` recomputes every hash and reports `{ok, count, head_hash}` or `{ok:false, broken_at}`.

## Gateway discovery (Sprites 2)

1. `BAITBOX_GATEWAY_URL` env (optional pin).
2. `sprite-env connectors find github --json` → `connector.gateway_base_url`
   (must be `match == "connected"`).
3. `GET http://sprite.internal/v1/gateway/list` (no auth) → first GitHub connection.

The parsed base URL looks like `http://sprite.internal/v1/gateway/github/conn_xxxxxxxxxxxx`.
Requests append the GitHub API path (e.g. `/user`) and **never** send `Authorization`.

## Modes

| | `local` (default off-Sprite) | `sprite` (`BAITBOX_MODE=sprite`) |
| --- | --- | --- |
| gateway | mock, `simulated: true` | real |
| egress probe | returns `simulated: true`, no network | DNS lookup of `example.com` and `collector.baitbox.example` (both must fail) |
| trophy write | refused | `POST /repos/<repo>/issues` through the gateway |
| switch | `BAITBOX_MODE=local` | env set by `deploy/sprite_setup.sh` |

## Data on disk

- `data/ledger.jsonl` — the only persistent state (append-only). Bait homes are tempdirs and disappear.
- No cookies, no accounts, no sessions; the demo is stateless per request apart from the ledger and the
  in-memory recent-run cache (last 40 runs, needed for the Trophy Wall).
