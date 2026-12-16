#!/usr/bin/env bash
# Live rug-pull demo (spec 21.1): needs `make up`. Pins weather.get_forecast, flips its description
# on the tool server, and shows the firewall quarantine it and halt the run. Re-approves v2 at the end.
set -euo pipefail
cd "$(dirname "$0")/.."
export DOCKER_CONTEXT="${DOCKER_CONTEXT:-colima}"
W=(./bin/warden --as sec)
COMPOSE=(docker compose --env-file env.example)
[ -f .env ] && COMPOSE+=(--env-file .env)
[ -f .env.local ] && COMPOSE+=(--env-file .env.local)
toggle() { # $1 = true|false
  "${COMPOSE[@]}" exec -T tools-weather python -c \
    "import urllib.request as u;print(u.urlopen(u.Request('http://127.0.0.1:8200/admin/rugpull',data=b'{\"on\": $1}',method='POST',headers={'Content-Type':'application/json'}),timeout=5).read().decode())"
}
step() { printf '\n== %s\n' "$*"; }
weather_tools() { "${W[@]}" tools list --server weather; }

# A failure between steps 3 and 6 must not leave weather poisoned (every warden run would then
# answer SKILLS_INVALID after the next api restart).
cleanup() {
  status=$?
  if [ "$status" -ne 0 ]; then
    echo "demo failed: switching the weather rug pull off" >&2
    toggle false || echo "could not switch it off: POST /admin/rugpull {\"on\": false} on tools-weather" >&2
    echo "re-approve the weather definition by id: warden tools list --server weather, then warden tools approve <id>" >&2
  fi
}
trap cleanup EXIT

step "1. weather server clean; sync and pin the current definition"
toggle false
"${W[@]}" tools sync --server weather
"${W[@]}" tools approve --all --server weather
weather_tools

step "2. a call with the pinned definition is allowed"
uv run python scripts/demo_rugpull_call.py --expect allowed

step "3. the server swaps in a poisoned description (rug pull)"
toggle true

step "4. the next call (new run) is denied TOOL_DEFINITION_CHANGED and the run is halted"
uv run python scripts/demo_rugpull_call.py --expect blocked:TOOL_DEFINITION_CHANGED
quarantined=$(weather_tools | grep -c quarantined || true)
[ "$quarantined" -ge 1 ] || { echo "UNEXPECTED: no quarantined weather definition" >&2; exit 1; }
weather_tools

step "5. the audit log is intact"
"${W[@]}" audit verify

step "6. restore: clean description, then review and approve the re-pinned definition by id"
toggle false
"${W[@]}" tools sync --server weather
# --all never approves a changed definition: take the pending id explicitly (shows the diff first).
pending=$("${W[@]}" tools list --server weather --json | python3 -c '
import json, sys
print(" ".join(d["id"] for d in json.load(sys.stdin)["tools"] if d["status"] == "pending_review"))')
[ -n "$pending" ] || { echo "UNEXPECTED: no pending weather definition after the restore" >&2; exit 1; }
for id in $pending; do "${W[@]}" tools approve "$id"; done
weather_tools
step "7. a call with the re-approved definition is allowed again"
uv run python scripts/demo_rugpull_call.py --expect allowed
