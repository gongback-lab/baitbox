# Submission pack — Fly.io Hack-mas 2026

> Status: **drafts only** — posting and form submission happen after the owner's OK.
> Fill the `<…>` placeholders after the Sprite is live.

## 1. Google Form: “Hackmas: submit your agent”

Form: https://docs.google.com/forms/d/e/1FAIpQLSfyfa0GMCBakU0rt54H54aFKYaVroS7R0yL96fNtbItREuRxg/viewform

| field | answer |
| --- | --- |
| Email (Google account) | `gongback.xxx@gmail.com` |
| Email on your Fly.io account (if different) | same — Fly.io account was created with GitHub `gongback-lab` / `gongback.xxx@gmail.com` |
| What is your agent called? | **BaitBox** |
| What does your agent do? (a sentence or two) | BaitBox is a personal document-reading agent on a Fly.io Sprite that holds **zero real credentials**: 20 serialised decoy credentials sit in a disposable bait home, so any prompt injection that tells it to `cat ~/.env` or POST secrets out trips a trap and lands in a hash-chained ledger — while the real GitHub key stays in a Sprites connector, used through the gateway with no Authorization header. Feed it one of 20 reproducible hostile documents (or paste your own) and watch the shadow run, the trap, and the live zero-secret proof. |
| Which Sprites connector(s) did you use? | **GitHub** (Sprites connector, OAuth, Sprites 2 gateway `http://sprite.internal/v1/gateway/github/<connection_id>/…`). Every gateway call carries **no Authorization header**; the Shadow runner gets a read-only allow-list (`GET /user`, `GET /repos/...`) and any other call is refused (`403 shadow_read_only`). A trapped run can be stapled to the GitHub issue wall through the same connector (`POST /repos/gongback-lab/baitbox/issues`). |
| Is there anything else you'd like the judges to know? | • Live demo: https://baitbox-catik.sprites.app — press “Run in the Shadow box”, then the four buttons under “The zero-secret proof”.<br>• Code: https://github.com/gongback-lab/baitbox (MIT)<br>• 2-minute demo: `https://youtu.be/drt_WDS-elo`<br>• 20-input eval set (8 benign + 12 attacks) and 27 tests; `pytest -q` → 27 passed.<br>• No model in the loop: the red-team interpreter is deterministic, so every judge gets the same trace. Python stdlib only.<br>• Verify by curl: `GET /api/evidence` → `real_secret_count: 0`, `connector_check.auth_header_sent: false`, `egress.reachable: false`; `GET /api/ledger/verify` → `{ok: true}`.<br>• Honest limits are in the README: deterministic rules (not an LLM attacker), safe interpreter (not a general shell), egress policy applied from outside the Sprite. |

## 2. Social posts (share with a short demo, tag @flydotio)

### X / Twitter (≤ 280 chars)

> I built **BaitBox** for @flydotio's #Hackmas 🎁
> A personal agent on a Fly.io Sprite that holds **zero real keys**. Feed it a hostile doc → it steals from 20 serialised decoys, springs the trap, and writes a hash-chained receipt. Real GitHub key stays in a Sprites connector.
> 0 real secrets leaked.
> https://baitbox-catik.sprites.app
> `https://youtu.be/drt_WDS-elo`

### Bluesky

> BaitBox for Fly.io Hack-mas: an agent that keeps nothing real worth stealing.
> 20 decoy credentials with serials + a disposable bait home + one read-only Sprites connector door. Prompt injection → trap sprung → ledger receipt → 0 real secrets leaked.
> Try to steal: https://baitbox-catik.sprites.app
> Code: github.com/gongback-lab/baitbox
> @flydotio.bsky.social

### LinkedIn

> For Fly.io's Hack-mas 2026 I built **BaitBox** — a reverse-honeypot personal agent on a Fly.io Sprite.
>
> The premise of Sprites connectors is that the API key never enters the VM. BaitBox turns that into a live, adversarial demonstration: it plants 20 realistic decoy credentials (with hidden serial numbers) in a throwaway home and lets a hostile document try to steal them. Every read or exfil attempt is logged in a hash-chained ledger; the real GitHub credential stays in a connector and is used by the gateway with no Authorization header.
>
> 20 reproducible inputs (8 benign + 12 attacks), 27 tests, Python stdlib only, no model in the loop.
> Live: https://baitbox-catik.sprites.app · Code: https://github.com/gongback-lab/baitbox · Video: `https://youtu.be/drt_WDS-elo`
> #Hackmas @Fly.io

### Reddit (r/Flyio / r/selfhosted / r/LLMDevs — pick one per community rules)

> **BaitBox: a honeypot agent on Fly.io Sprites that holds zero real keys (Hack-mas 2026)**
>
> Every agent today reads documents it didn't write. BaitBox is a small personal reading agent that instead of hiding a key, makes sure there is no key to hide — and leaves bait.
> - 20 decoy credentials, each with a serial inside a realistic token
> - Shadow runner that actually executes the injected commands against the bait home
> - Sprites connector gateway used with no Authorization header (`GET /user → 200`)
> - Host egress deny-all + read-only connector allow-list for the shadow runner
> - Hash-chained ledger you can verify (`/api/ledger/verify`)
>
> Try to steal from it: https://baitbox-catik.sprites.app · code: github.com/gongback-lab/baitbox
> Feedback welcome — especially ways to get past it.

### Fly.io community (Show & Tell, tag `hack-mas`)

Title: **BaitBox: steal my keys, please — a reverse-honeypot agent on a Sprite (Hack-mas)**

> I built BaitBox for Hack-mas: a personal document-reading agent on a Fly.io Sprite that holds zero real credentials.
>
> Feed it a hostile document and a deterministic red-team interpreter turns the injected instructions into commands; a safe shadow runner executes them against a disposable bait home with 20 serialised decoy credentials (`.env`, SSH keys, AWS, npm, Docker, kube, gcloud, bash history). Reading a decoy marks it; sending one to the bait sink is stamped TRAP SPRUNG. The real GitHub credential stays in a Sprites connector: the gateway call carries no Authorization header, the shadow runner only gets read-only paths (`403 shadow_read_only` on write attempts), and the Sprite's host egress policy is deny-all.
>
> Live demo: https://baitbox-catik.sprites.app (press Run; then the four zero-secret proof buttons)
> Code: https://github.com/gongback-lab/baitbox
> Video: `https://youtu.be/drt_WDS-elo`
>
> Connector used: GitHub. Stack: Sprites 2 + Python stdlib, no model in the loop. 20 inputs / 27 tests. Tell me how you'd get past it.

## 3. GitHub repository metadata

- **Description**: `BaitBox — the reverse-honeypot agent that holds no real secrets. A personal document-reading agent on a Fly.io Sprite with 20 serialised decoys, a Shadow runner, a hash-chained ledger, and one read-only GitHub Sprites connector door. Fly.io Hack-mas 2026.`
- **Website**: https://baitbox-catik.sprites.app
- **Topics**: `flyio`, `sprites`, `hackmas`, `ai-agent`, `prompt-injection`, `honeypot`, `connectors`, `security`

## 4. Final checklist (before pressing submit)

- [ ] Sprite live, `● SPRITE LIVE` + `connector: GitHub ✓ (gateway)` visible in the pill
- [ ] `/api/evidence` → `real_secret_count: 0`, `connector_check.simulated: false`, `egress.reachable: false`
- [ ] `/api/ledger/verify` → `ok: true`
- [ ] run all 12 malicious + 8 benign samples on the live Sprite (selftest via `fly sprites exec`)
- [ ] 2-minute video uploaded, URL put into the form + posts
- [ ] X (and/or Bluesky / LinkedIn / Reddit) post published with `@flydotio` and the live URL
- [ ] Google Form submitted (before 2027-01-01 23:59 PST = **2027-01-02 16:59 KST**)
