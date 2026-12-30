#!/usr/bin/env bash
# BaitBox — deploy to a Fly.io Sprite (Sprites 2) and open it to the public.
#
# Usage (from the repo root, after `fly auth login`):
#   FLY_ORG=personal ./deploy/sprite_setup.sh
#
# What it does
#   1. creates the Sprite `baitbox` (idempotent: keeps going if it already exists)
#   2. clones this repo into /home/sprite/baitbox inside the Sprite
#   3. registers the `http` service on :8080 with BAITBOX_MODE=sprite
#   4. applies deploy/network-policy.json (deny-all egress, host-enforced)
#   5. makes the Sprite's URL public and prints it
#
# The GitHub Sprites connector is configured once in the Fly.io dashboard
# (see deploy/setup_connector.md) — no key ever goes into the Sprite.

set -euo pipefail

ORG="${FLY_ORG:-personal}"
SPRITE="${BAITBOX_SPRITE:-baitbox}"
REPO_URL="${BAITBOX_REPO_URL:-https://github.com/gongback-lab/baitbox.git}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
POLICY="$(cat "$HERE/network-policy.json")"
FLY="${FLY_BIN:-fly}"

log() { printf '\n\033[1;33m== %s\033[0m\n' "$*"; }

log "1/5  flyctl + org"
"$FLY" version
"$FLY" sprites --help >/dev/null

log "2/5  create Sprite '$SPRITE' in org '$ORG' (skipped if it already exists)"
"$FLY" sprites create -o "$ORG" "$SPRITE" --skip-console || \
  echo "  (Sprite exists or create returned non-zero — continuing)"

log "3/5  install BaitBox into /home/sprite/baitbox"
"$FLY" sprites exec -o "$ORG" -s "$SPRITE" --timeout 5m -- bash -lc \
  "mkdir -p /home/sprite && cd /home/sprite && (test -d baitbox/.git && cd baitbox && git pull --ff-only || git clone --depth 1 '$REPO_URL' baitbox)"

log "4/5  register the http service and apply the deny-all egress policy"
# Sprites 2 uses `sprite-env service register`; older images use `services create`.
"$FLY" sprites exec -o "$ORG" -s "$SPRITE" -- bash -lc '
  cd /home/sprite/baitbox
  if sprite-env service register --help >/dev/null 2>&1; then
    sprite-env service register http --port 8080 --protocol http --restart always \
      --env BAITBOX_MODE=sprite --env BAITBOX_PORT=8080 --env BAITBOX_REPO=gongback-lab/baitbox \
      -- python3 /home/sprite/baitbox/app.py
  else
    sprite-env services create http --http-port 8080 --restart always \
      --env BAITBOX_MODE=sprite --env BAITBOX_PORT=8080 --env BAITBOX_REPO=gongback-lab/baitbox \
      -- python3 /home/sprite/baitbox/app.py
  fi'

# Egress policy is set from OUTSIDE the Sprite (inside it is read-only).
# Uses the control-plane SSH endpoint documented at docs.fly.io/sprites/sprites-2/egress-policies.
if command -v ssh >/dev/null 2>&1; then
  ssh "$ORG@sprites.dev" "sprite network-policy set $SPRITE --input-json '$POLICY'" || \
    echo "  (network policy was not applied over SSH — open an SSH session once, or set it via the Sprites API)"
else
  echo "  ssh not found: apply deploy/network-policy.json via the Sprites API or SSH (see README)"
fi

log "5/5  make the Sprite URL public and print it"
"$FLY" sprites config update -o "$ORG" "$SPRITE" --url-auth public
"$FLY" sprites info -o "$ORG" "$SPRITE" | tee /dev/stderr | sed -n '1,40p'

echo
echo "Next: open the URL above and press 'Run in the Shadow box'."
echo "Verify from inside the Sprite:  fly sprites exec -o $ORG -s $SPRITE -- bash /home/sprite/baitbox/deploy/smoke_test_sprite.sh"
