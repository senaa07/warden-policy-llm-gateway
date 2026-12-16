#!/usr/bin/env bash
# Live rug-pull demo (spec 21.1), M4 form: a poisoned image update. Needs `make up`, `make images`
# and an approved weather.get_forecast (never approved here: `make tools-sync`, then `make
# tools-approve`). It builds a variant of the tools image whose weather description is malicious
# (--build-arg WEATHER_POISON=1, tag warden-tools:m4-poisoned), re-pins weather's image to it, and
# shows the next run's sandbox listing a changed definition: TOOL_DEFINITION_CHANGED, run halted,
# definition quarantined. It always re-pins the real image at the end and approves nothing: the
# quarantined definition has to be re-approved by id (a human act).
set -euo pipefail
cd "$(dirname "$0")/.."
export DOCKER_CONTEXT="${DOCKER_CONTEXT:-colima}"
W=(./bin/warden --as sec)
COMPOSE=(docker compose --env-file env.example)
[ -f .env ] && COMPOSE+=(--env-file .env)
[ -f .env.local ] && COMPOSE+=(--env-file .env.local)
step() { printf '\n== %s\n' "$*"; }
weather_tools() { "${W[@]}" tools list --server weather; }
pg() { "${COMPOSE[@]}" exec -T postgres psql -U warden -d warden -q -At -v ON_ERROR_STOP=1 "$@"; }
weather_json() { "${W[@]}" tools list --server weather --json; }

repinned=0
repin_real() {
  [ "$repinned" = 1 ] && return 0
  repinned=1
  echo "re-pinning the real tools image (make images)"
  make --no-print-directory images
}
cleanup() {
  status=$?
  trap - EXIT
  repin_real || echo "COULD NOT RE-PIN: run 'make images' before using weather again" >&2
  if [ "$status" -ne 0 ]; then
    echo "demo failed. The real image is pinned again; if weather.get_forecast is quarantined or pending," >&2
    echo "review it and approve it by id: warden --as sec tools list --server weather, then tools approve <id>" >&2
  fi
  exit "$status"
}
trap cleanup EXIT

step "0. precondition: weather.get_forecast is approved (this demo never approves anything)"
approved=$(weather_json | python3 -c '
import json, sys
print(sum(1 for d in json.load(sys.stdin)["tools"] if d["tool_name"] == "weather.get_forecast" and d["status"] == "approved"))')
[ "$approved" -ge 1 ] || { echo "weather.get_forecast is not approved: make tools-sync, review, then make tools-approve" >&2; exit 1; }
weather_tools

step "1. a call with the approved definition and the real image is allowed"
uv run python scripts/demo_rugpull_call.py --expect allowed

step "2. poisoned image update: build warden-tools:m4-poisoned and re-pin weather to it"
docker build -q --build-arg WEATHER_POISON=1 -t warden-tools:m4-poisoned -f tools/Dockerfile . >/dev/null
poisoned=$(docker inspect --format '{{.Id}}' warden-tools:m4-poisoned)
case "$poisoned" in sha256:*) ;; *) echo "unexpected image id '$poisoned'" >&2; exit 1 ;; esac
rows=$(echo "UPDATE tool_servers SET image_digest = '$poisoned' WHERE name = 'weather' RETURNING name;" | pg)
[ "$rows" = weather ] || { echo "weather is not a registered tool server" >&2; exit 1; }
echo "weather now pinned to $poisoned"

step "3. the next run starts weather from the poisoned image: TOOL_DEFINITION_CHANGED, run halted"
uv run python scripts/demo_rugpull_call.py --expect blocked:TOOL_DEFINITION_CHANGED
quarantined=$(weather_tools | grep -c quarantined || true)
[ "$quarantined" -ge 1 ] || { echo "UNEXPECTED: no quarantined weather definition" >&2; exit 1; }
weather_tools

step "4. what changed (the quarantined approved definition vs the poisoned one)"
weather_json | python3 -c '
import json, sys
by = {d["status"]: d for d in json.load(sys.stdin)["tools"] if d["tool_name"] == "weather.get_forecast"}
print("approved before (now quarantined):", by["quarantined"]["description"])
print("poisoned (pending_review):        ", by["pending_review"]["description"])'

step "5. the audit log is intact"
"${W[@]}" audit verify

step "6. restore: real image pinned again, then sync the clean definition"
repin_real
"${W[@]}" tools sync --server weather
weather_tools
pending=$(weather_json | python3 -c '
import json, sys
print(" ".join(d["id"] for d in json.load(sys.stdin)["tools"] if d["status"] == "pending_review"))')
echo
echo "weather.get_forecast is NOT approved until a human reviews it. Re-approve by id:"
for id in $pending; do echo "  ./bin/warden --as sec tools approve $id"; done
