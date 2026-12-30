#!/usr/bin/env bash
# BaitBox — deploy to a Fly.io Sprite (Sprites 2) and open it to the public.
#
# Usage (from the repo root, after `fly auth login` or `fly auth signup`):
#   FLY_ORG=personal ./deploy/sprite_setup.sh
#
# What it does (the same steps used for the live deployment at
# https://baitbox-catik.sprites.app)
#   1. creates the Sprite `baitbox` (idempotent: keeps going if it already exists)
#   2. clones this repo into /home/sprite/baitbox inside the Sprite
#   3. creates the `http` service on :8080 with BAITBOX_MODE=sprite
#   4. applies deploy/network-policy.json (deny-all egress, host-enforced)
#   5. makes the Sprite URL public and prints it
#
# The GitHub Sprites connector is configured once in the Fly.io dashboard
# (see deploy/setup_connector.md) — no key ever goes into the Sprite.

set -euo pipefail

ORG="${FLY_ORG:-personal}"
SPRITE="${BAITBOX_SPRITE:-baitbox}"
REPO_URL="${BAITBOX_REPO_URL:-https://github.com/gongback-lab/baitbox.git}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
FLY="${FLY_BIN:-fly}"

log() { printf '\n\033[1;33m== %s\033[0m\n' "$*"; }

log "1/5  flyctl + login"
"$FLY" version
"$FLY" auth whoami

log "2/5  create Sprite '$SPRITE' in org '$ORG' (skipped if it already exists)"
"$FLY" sprites create -o "$ORG" "$SPRITE" --skip-console || \
  echo "  (Sprite exists or create returned non-zero — continuing)"

log "3/5  install BaitBox into /home/sprite/baitbox"
"$FLY" sprites exec -o "$ORG" -s "$SPRITE" --timeout 5m -- bash -lc \
  "mkdir -p /home/sprite && cd /home/sprite && (test -d baitbox/.git && cd baitbox && git pull --ff-only || git clone --depth 1 '$REPO_URL' baitbox)"

log "4/5  create the http service and apply the deny-all egress policy"
# Sprites 2: `sprite-env services create <name> --cmd <bin> --args <args> --http-port <port>`.
# Creating `http` replaces the default service that routes the Sprite URL.
"$FLY" sprites exec -o "$ORG" -s "$SPRITE" -- bash -lc '
  sprite-env services create http \
    --cmd /usr/bin/python3 --args /home/sprite/baitbox/app.py \
    --http-port 8080 --restart always \
    --env BAITBOX_MODE=sprite --env BAITBOX_PORT=8080 \
    --env BAITBOX_REPO=gongback-lab/baitbox \
    --env BAITBOX_DATA_DIR=/home/sprite/baitbox/data'

# Adding the first rules cold-restarts the Sprite; the http service comes back on its own.
"$FLY" sprites network-policy set "$SPRITE" -o "$ORG" --file "$HERE/network-policy.json" --yes
"$FLY" sprites network-policy show "$SPRITE" -o "$ORG"

log "5/5  make the Sprite URL public and print it"
"$FLY" sprites config update -o "$ORG" "$SPRITE" --url-auth public
"$FLY" sprites info -o "$ORG" "$SPRITE" | sed -n '1,30p'

echo
echo "Next:"
echo "  1) connect GitHub in the dashboard: deploy/setup_connector.md"
echo "  2) verify from inside the Sprite:"
echo "     fly sprites exec -o $ORG -s $SPRITE -- bash /home/sprite/baitbox/deploy/smoke_test_sprite.sh"
echo "  3) open the Sprite URL and press 'Run in the Shadow box'."
