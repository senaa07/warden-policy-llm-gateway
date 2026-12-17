#!/usr/bin/env bash
# Live check (not CI): the browser app (api:8001) is on `core` only. A throwaway container on
# toolnet must not connect to it, one on core must. Needs `make up`.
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
[ $fail = 0 ] && echo "web isolation ok"
exit $fail
