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

step "1. weather server clean; sync and pin the current definition"
toggle false
"${W[@]}" tools sync --server weather
"${W[@]}" tools approve --all --server weather
weather_tools

step "2. a call with the pinned definition is allowed"
uv run python scripts/demo_rugpull_call.py

step "3. the server swaps in a poisoned description (rug pull)"
toggle true

step "4. the next call (new run) is denied TOOL_DEFINITION_CHANGED and the run is halted"
uv run python scripts/demo_rugpull_call.py || true
weather_tools

step "5. the audit log is intact"
"${W[@]}" audit verify

step "6. restore: clean description, review and approve the new definition"
toggle false
"${W[@]}" tools sync --server weather
"${W[@]}" tools approve --all --server weather
weather_tools
