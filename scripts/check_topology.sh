#!/usr/bin/env bash
# Live check of the network split (ADR-0028): only the gateway reaches the internet.
# Probes run from a throwaway alpine sharing each service's network namespace (the firewall image
# is distroless), so they see exactly what that service sees.
set -uo pipefail

CTX="${DOCKER_CONTEXT:-colima}"
D="docker --context $CTX"
PROJECT="${COMPOSE_PROJECT_NAME:-warden}"
IMAGE="alpine:3.20"
URL="https://example.com"
fail=0

cid() { $D ps -q --filter "label=com.docker.compose.project=$PROJECT" --filter "label=com.docker.compose.service=$1" | head -1; }
probe() { # <netns target args...> -- <url>
  $D run --rm "${@:1:$#-1}" "$IMAGE" wget -q -T 5 -O /dev/null "${@: -1}" >/dev/null 2>&1
}
check_blocked() { # <label> <docker network args...>
  local label="$1"; shift
  # Positive control: the probe container itself must start with these args, so a docker or runtime
  # error is not mistaken for "blocked".
  if ! $D run --rm "$@" "$IMAGE" true >/dev/null 2>&1; then echo "$label: FAIL (probe container could not start)" >&2; fail=1; return; fi
  if probe "$@" "$URL"; then echo "$label: FAIL (reached $URL)" >&2; fail=1; else echo "$label: ok (no internet)"; fi
}

for svc in firewall api model-serving web; do
  id=$(cid "$svc")
  if [ -z "$id" ]; then echo "$svc: FAIL (container not running)" >&2; fail=1; continue; fi
  check_blocked "$svc" --network "container:$id"
done

# A tool sandbox: a runsc container on a fresh internal network, as the manager creates them.
net="warden-topology-check-$$"
$D network create --internal "$net" >/dev/null
check_blocked "tool-sandbox" --runtime runsc --network "$net"
$D network rm "$net" >/dev/null

gw=$(cid gateway)
if [ -n "$gw" ] && probe --network "container:$gw" "$URL"; then
  echo "gateway: ok (reaches internet)"
else
  echo "gateway: FAIL (cannot reach $URL)" >&2; fail=1
fi

# Host Ollama is reached only through the edge relay (http://edge:11434).
ms=$(cid model-serving)
if [ -n "$ms" ] && $D run --rm --network "container:$ms" "$IMAGE" wget -q -T 5 -O - http://edge:11434/api/version 2>/dev/null | grep -q '"version"'; then
  echo "model-serving -> edge -> host ollama: ok"
else
  echo "model-serving -> edge -> host ollama: FAIL" >&2; fail=1
fi
# The Ollama relay allows only the inference paths model-serving uses; model management is refused.
api=$(cid api)
code=$($D run --rm --network "container:$api" "$IMAGE" sh -c 'wget -q -T 5 -O /dev/null --post-data "{}" http://edge:11434/api/pull 2>&1 | grep -o "403 Forbidden"' 2>/dev/null)
if [ "$code" = "403 Forbidden" ]; then echo "edge ollama relay: ok (POST /api/pull from api refused)"; else echo "edge ollama relay: FAIL (/api/pull not refused)" >&2; fail=1; fi
# edge is the accepted residual (ADR-0028): HAProxy with fixed backends, not required to be offline.
ed=$(cid edge)
if [ -n "$ed" ] && probe --network "container:$ed" "$URL"; then
  echo "edge: note (can reach the internet; accepted residual, fixed HAProxy backends only)"
else
  echo "edge: note (no internet)"
fi
exit "$fail"
