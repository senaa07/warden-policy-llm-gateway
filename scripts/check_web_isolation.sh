#!/usr/bin/env bash
# Live check (not CI): the browser app (api:8001) and the web gateway (web:8080) are on `core` only.
# A throwaway container on toolnet must not connect to them, one on core must; the gateway publishes
# nothing itself, answers a wrong Host with 421 and carries the security headers on every response
# (also the api's 401). Needs `make up`.
set -uo pipefail

CTX="${DOCKER_CONTEXT:-colima}"
D="docker --context $CTX"
PROJECT="${COMPOSE_PROJECT_NAME:-warden}"
IMAGE="alpine:3.20"
WEB_ADDR="${WARDEN_WEB_BIND_HOST:-10.231.78.200}"
fail=0

reach() { # <network> <host> <port>
  $D run --rm --network "$1" "$IMAGE" nc -z -w 3 "$2" "$3" >/dev/null 2>&1
}
control() { $D run --rm --network "$1" "$IMAGE" true >/dev/null 2>&1; }

for net in "${PROJECT}_core" "${PROJECT}_toolnet"; do
  control "$net" || { echo "$net: FAIL (probe container could not start)" >&2; fail=1; }
done
[ $fail = 0 ] || exit 1

if reach "${PROJECT}_core" api 8001; then echo "core -> api:8001: ok (reachable)"; else echo "core -> api:8001: FAIL (not reachable)" >&2; fail=1; fi
if reach "${PROJECT}_core" api 8000; then echo "core -> api:8000: ok (reachable)"; else echo "core -> api:8000: FAIL (not reachable)" >&2; fail=1; fi
for target in api "$WEB_ADDR"; do
  if reach "${PROJECT}_toolnet" "$target" 8001; then echo "toolnet -> $target:8001: FAIL (reachable)" >&2; fail=1; else echo "toolnet -> $target:8001: ok (blocked)"; fi
done

# --- the web gateway ---------------------------------------------------------------------------
PORT="${WEB_HOST_PORT:-18000}"
BASE="http://127.0.0.1:$PORT"
CSP="default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'"
ok() { echo "$1: ok"; }
bad() { echo "$1: FAIL${2:+ ($2)}" >&2; fail=1; }

if reach "${PROJECT}_core" web 8080; then ok "core -> web:8080 (reachable)"; else bad "core -> web:8080" "not reachable"; fi
webid=$($D ps -q --filter "label=com.docker.compose.project=$PROJECT" --filter "label=com.docker.compose.service=web" | head -1)
webip=$($D inspect -f "{{(index .NetworkSettings.Networks \"${PROJECT}_core\").IPAddress}}" "$webid" 2>/dev/null)
nnets=$($D inspect -f '{{len .NetworkSettings.Networks}}' "$webid" 2>/dev/null)
[ "$nnets" = 1 ] && ok "web is on one network (core)" || bad "web networks" "expected only core, got $nnets"
for target in web "$webip"; do
  if reach "${PROJECT}_toolnet" "$target" 8080; then bad "toolnet -> $target:8080" "reachable"; else ok "toolnet -> $target:8080 (blocked)"; fi
done
[ -z "$($D port "$webid" 2>/dev/null)" ] && ok "web publishes no host port" || bad "web publishes a host port" "$($D port "$webid")"

code() { curl -s -o /dev/null -w '%{http_code}' "$@"; }
[ "$(code -H 'Host: evil.test:18000' "$BASE/")" = 421 ] && ok "Host evil.test -> 421" || bad "Host evil.test" "want 421"
[ "$(code -H "Host: evil.test:$PORT" "$BASE/api/v1/session")" = 421 ] && ok "Host evil.test on /api -> 421" || bad "Host evil.test on /api" "want 421"
[ "$(code -H "Host: localhost:$PORT" "$BASE/")" = 200 ] && ok "Host localhost -> 200" || bad "Host localhost" "want 200"
[ "$(code -H "Host: 127.0.0.1:$PORT" "$BASE/")" = 200 ] && ok "Host 127.0.0.1 -> 200" || bad "Host 127.0.0.1" "want 200"

check_headers() { # <label> <header dump>
  local label="$1" h; h=$(echo "$2" | tr -d '\r' | tr 'A-Z' 'a-z')
  local want="content-security-policy: $(echo "$CSP" | tr 'A-Z' 'a-z')"
  echo "$h" | grep -qxF "$want" || bad "$label CSP" "missing or not exact"
  for hd in "x-content-type-options: nosniff" "referrer-policy: no-referrer" "cross-origin-opener-policy: same-origin"; do
    echo "$h" | grep -qxF "$hd" || bad "$label header" "missing '$hd'"
  done
  echo "$h" | grep -q '^permissions-policy: .*camera=()' || bad "$label permissions-policy" "missing"
  echo "$h" | grep -E '^server:' | grep -q '[0-9]' && bad "$label server header" "has a version"
  echo "$label headers: checked"
}
check_headers "/" "$(curl -sI -H "Host: localhost:$PORT" "$BASE/")"
check_headers "/ (421)" "$(curl -sI -H 'Host: evil.test:18000' "$BASE/")"
check_headers "/nope (SPA fallback)" "$(curl -sI -H "Host: localhost:$PORT" "$BASE/nope")"
api_h=$(curl -si -H "Host: localhost:$PORT" "$BASE/api/v1/session")
[ "$(echo "$api_h" | head -1 | awk '{print $2}')" = 401 ] && ok "/api/v1/session without a cookie -> 401" || bad "/api/v1/session" "want 401"
check_headers "/api/v1/session (401)" "$api_h"
big=$(head -c 70000 /dev/zero | tr '\0' a)
h413=$(curl -si -X POST -H "Host: localhost:$PORT" -H 'Content-Type: application/json' --data-binary "$big" "$BASE/api/v1/login")
[ "$(echo "$h413" | head -1 | awk '{print $2}')" = 413 ] && ok "body over 64k -> 413" || bad "body limit" "want 413"
check_headers "/api/v1/login (413)" "$h413"
check_headers "/api/v1/nope (api 404)" "$(curl -si -H "Host: localhost:$PORT" "$BASE/api/v1/nope")"
h403=$(curl -si -X POST -H "Host: localhost:$PORT" -H 'Origin: http://evil.test' -H 'Content-Type: application/json' --data '{"username":"a","password":"b"}' "$BASE/api/v1/login")
[ "$(echo "$h403" | head -1 | awk '{print $2}')" = 403 ] && ok "foreign Origin write -> 403" || bad "foreign Origin" "want 403"
check_headers "/api/v1/login (403)" "$h403"
# 502 needs the api stopped; it is not provoked here.
[ $fail = 0 ] && echo "web isolation ok"
exit $fail
