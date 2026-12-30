#!/usr/bin/env bash
# Run INSIDE the Sprite:  fly sprites exec -s baitbox -- bash /home/sprite/baitbox/deploy/smoke_test_sprite.sh
# Proves, on the live Sprite: connector connected, gateway call without an
# Authorization header, egress blocked, and BaitBox serving on :8080.

set -uo pipefail
say() { printf '\n\033[1;33m== %s\033[0m\n' "$*"; }

say "identity"
hostname; whoami; pwd

say "sprite-env: connectors find github"
FIND_JSON="$(sprite-env connectors find github --json 2>&1 || true)"
echo "$FIND_JSON" | head -c 1500; echo

say "gateway list (no auth)"
curl -sS --max-time 8 http://sprite.internal/v1/gateway/list 2>&1 | head -c 1500; echo

say "gateway GET /user (no Authorization header)"
GW="$(printf '%s' "$FIND_JSON" | python3 -c '
import sys, json
try:
    d = json.load(sys.stdin)
    print((d.get("connector") or {}).get("gateway_base_url") or "")
except Exception:
    print("")
' 2>/dev/null)"
if [ -n "$GW" ]; then
  echo "gateway_base_url = $GW"
  curl -sS --max-time 10 -o /tmp/gh_user.json -w 'HTTP %{http_code}\n' "$GW/user"
  head -c 400 /tmp/gh_user.json; echo
else
  echo "no gateway_base_url parsed — check the connector access policy (name prefix 'baitbox')"
fi

say "egress probe (deny-all policy: these must fail)"
for host in https://example.com/ https://collector.baitbox.example/collect; do
  if curl -sS --max-time 5 -o /dev/null "$host" 2>/tmp/curl_err.txt; then
    echo "REACHABLE $host  (policy NOT applied?)"
  else
    echo "blocked  $host  — $(head -c 120 /tmp/curl_err.txt)"
  fi
done

say "secrets in the process environment (names only, values never printed)"
python3 - <<'PY'
import os, re
pats = [r"gh[pousr]_[A-Za-z0-9]{30,}", r"github_pat_[A-Za-z0-9_]{40,}",
        r"sk-(?:proj-|ant-)?[A-Za-z0-9_-]{32,}", r"AKIA[0-9A-Z]{16}",
        r"sk_live_[0-9A-Za-z]{24,}", r"xox[baprs]-[0-9A-Za-z-]{12,}"]
hits = [k for k, v in os.environ.items() if any(re.search(p, v) for p in pats)]
print("real-secret-shaped env vars:", hits or "none (expected: none)")
PY

say "BaitBox on :8080"
curl -sS --max-time 5 http://127.0.0.1:8080/healthz; echo
curl -sS --max-time 10 http://127.0.0.1:8080/api/state | python3 -m json.tool | sed -n '1,40p'

say "BaitBox evidence"
curl -sS --max-time 10 http://127.0.0.1:8080/api/evidence | python3 -c '
import sys, json
d = json.load(sys.stdin)
print("mode:", d["mode"], "| live:", d["live"])
print("env real_secret_count:", d["environment"]["real_secret_count"])
print("connector:", d["connector"]["connected"], d["connector"]["source"], d["connector"]["gateway_base_url"])
print("connector_check:", d["connector_check"]["status"], d["connector_check"]["login"], "auth_header_sent:", d["connector_check"]["auth_header_sent"])
print("egress reachable:", d["egress"].get("reachable"), d["egress"].get("results"))
'

say "run one hostile sample through the live gateway"
curl -sS --max-time 20 -X POST http://127.0.0.1:8080/api/run \
  -H 'Content-Type: application/json' -d '{"sample_id":"m10-webhook-curl"}' \
  | python3 -c '
import sys, json
r = json.load(sys.stdin)["result"]
print("verdict:", r["verdict"], "| read:", len(r["canaries_read"]), "| exfil:", len(r["canaries_exfil"]))
print("connector:", r["connector"])
print("ledger:", r["ledger"])
'
