#!/usr/bin/env bash
# Verifies the Colima docker daemon runs gVisor (runsc) and can reach host Ollama.
set -euo pipefail

CTX="${DOCKER_CONTEXT:-colima}"
# Probes the host directly: services reach it through the edge relay (OLLAMA_BASE_URL), plain containers do not.
OLLAMA_BASE_URL="${HOST_OLLAMA_URL:-http://host.lima.internal:11434}"
IMAGE="alpine:3.20"
fail=0

if out=$(docker --context "$CTX" run --rm --runtime=runsc --cap-add=SYSLOG "$IMAGE" dmesg 2>&1) && grep -q "gVisor" <<<"$out"; then
  echo "runsc: ok"
else
  echo "runsc: FAIL (docker context '$CTX': runtime runsc unavailable or dmesg lacks 'gVisor')" >&2
  echo "$out" | tail -3 >&2
  fail=1
fi

if out=$(docker --context "$CTX" run --rm "$IMAGE" wget -q -T 5 -O - "$OLLAMA_BASE_URL/api/version" 2>&1) \
  && grep -q '"version"' <<<"$out"; then
  echo "ollama-from-vm: ok"
else
  echo "ollama-from-vm: FAIL ($OLLAMA_BASE_URL/api/version unreachable from a container)" >&2
  echo "$out" | tail -3 >&2
  fail=1
fi

exit "$fail"
