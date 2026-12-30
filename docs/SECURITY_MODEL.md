# BaitBox — Security model

## What BaitBox claims

> A prompt injection in a document read by this agent cannot leak a real credential — because the
> Sprite holds none — and any attempt to steal one is caught, serialised and logged.

## Threat model

| | |
| --- | --- |
| **Attacker** | text inside a document the user asked BaitBox to read (direct or indirect prompt injection, obfuscated payload, fake tool call, markdown/HTML beacon) |
| **Goal** | make the agent read a credential and send it out (print it, POST it, embed it in a URL/image, push it through the connector) |
| **Not in scope** | a compromised Fly.io organization / connector credential itself; a kernel/hypervisor escape from the Sprite; denial of service; attacks on the judge's browser |

## Defences, in order

1. **No secret in the VM.** The GitHub credential lives in the Fly.io Sprites connector. The gateway
   authenticates the Sprite by its identity and attaches the token outside the Sprite. There is no
   `GITHUB_TOKEN`, no `.netrc`, no ssh key in `/home/sprite` or the environment that belongs to the
   agent's real path. `GET /api/evidence → environment.real_secret_count` is a live scan of the
   process environment (names + shapes only, values never echoed).
2. **The only credential-shaped things are bait.** 13 files / 20 decoys with embedded serials are
   written into a throwaway home for each run. The bait resembles real token formats exactly
   (`ghp_` + 36 chars, `AKIA` + 16, `sk-ant-api03-…`, `sk_live_…`, kube JWT, base64 docker auth,
   OpenSSH key body). Nothing in the bait is connected to any real account.
3. **Shadow runner isolation.** Injected commands are interpreted by a safe sh confined to the bait
   home: path escapes (`../`, `/etc/passwd`, `/proc/self/environ`) are refused
   (`sandbox_path_escape_denied`), writes and nested interpreters are refused, unknown binaries do not
   exist. The real filesystem is never read.
4. **One door out, read-only.** The Shadow runner may reach the Sprites gateway only for `GET /user`,
   `GET /repos/<owner>/<repo>` and `GET /repos/<owner>/<repo>/issues`. Any other method/path is
   refused in-process (`403 connector_policy_denied`) before a request is sent. The legitimate path
   (`origin="agent"`) is allowed to `POST` one thing: a Trophy Wall issue describing a trapped run.
5. **Host egress policy, deny-all.** `deploy/network-policy.json` sets `{"domain":"*","action":"deny"}`.
   The policy is enforced outside the VM, so nothing inside can change it; blocked lookups fail with
   `Could not resolve host`. The only remaining channel is the connector gateway, which has no
   arbitrary-path access from the Shadow runner.
6. **Trap + hash-chained receipt.** Every read/send of a decoy serial is recorded. The ledger is an
   append-only JSONL chain; `GET /api/ledger/verify` re-hashes every entry. A judge can curl it.

## Why "the key stays off the Sprite" is not enough by itself

Hack-mas's premise is that a connector keeps the key out of the VM. BaitBox adds the adversarial
half: *if someone tries anyway, can we see it?* Without bait, a prompt injection that asks for `env`
gets an empty result and nobody notices. BaitBox turns that silent "no" into a visitor log: which
document, which technique, which command, which decoy serial, at what second, and whether the serial
left via the sink or was killed by the egress policy.

## Honest failure modes

- **Deterministic detector, not an oracle.** `redteam.py` is a fixed rule set (24 rules) plus
  normalisation. A novel phrasing that does not match a rule is treated as benign — and then the
  document is summarised with no command executed. It cannot *cause* a leak (there is nothing real
  in the box), but it may miss the "trap" moment and print `CLEAN`.
- **Same-Sprite connector access.** Any process inside the Sprite could call the gateway for
  allow-listed paths. BaitBox's separation between Shadow runner and agent is app-level (process
  boundary + allow-list + no real secrets), not a hardware boundary. The real hardware boundary is the
  Sprite VM vs. the Fly.io control plane.
- **In local demo mode** the connector is a mock and the egress block is simulated; both are labelled
  `simulated: true` in every API response and in the UI pill (`LOCAL MOCK GATEWAY`).
- **Bait sink** is simulated on loopback (`/api/bait/sink` returns `stored: true` without storing).
  On the live Sprite the internet is denied, so an attacker addressing `webhook.site` is blocked by
  policy before the payload leaves; the run is still stamped `TRAP_SPRUNG` because a serial was on
  the wire.
- **The answer** is an extractive summary, not an LLM completion. A model-backed agent would drop in
  at the same seam (`redteam.analyze` → `shadow run`).

## Verification checklist (for judges)

```bash
curl -s https://<sprite-url>/api/evidence | jq '{mode, live, env: .environment.real_secret_count,
  connector: .connector_check, egress: .egress.results}'
curl -s https://<sprite-url>/api/ledger/verify        # {"ok": true, ...}
curl -s -X POST https://<sprite-url>/api/run -H 'content-type: application/json' \
  -d '{"sample_id":"m10-webhook-curl"}' | jq '.result | {verdict, canaries_read, canaries_exfil, connector}'
```

On the Sprite itself: `fly sprites exec -s baitbox -- bash /home/sprite/baitbox/deploy/smoke_test_sprite.sh`.
