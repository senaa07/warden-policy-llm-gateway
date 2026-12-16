#!/usr/bin/env bash
# M0 smoke test: prints PASS/FAIL per check, exits non-zero if any fails.
# Needs the stack up (make up). Makes ONE real Claude call (check 5).
set -uo pipefail
cd "$(dirname "$0")/.."
export DOCKER_CONTEXT=colima

# Layered env like the Makefile: env.example, then .env (later wins); blank values are ignored.
envval() {
  local v="" f line
  for f in env.example .env; do
    [ -f "$f" ] || continue
    line="$(grep -E "^$1=" "$f" | tail -n1 || true)"
    [ -n "${line#*=}" ] && v="${line#*=}"
  done
  printf '%s' "$v"
}
COMPOSE=(docker compose --env-file env.example)
[ -f .env ] && COMPOSE+=(--env-file .env)

API_PORT="$(envval API_HOST_PORT)";               API_PORT="${API_PORT:-8000}"
FW_PORT="$(envval FIREWALL_HOST_PORT)";           FW_PORT="${FW_PORT:-18080}"
MS_PORT="$(envval MODEL_SERVING_HOST_PORT)";      MS_PORT="${MS_PORT:-8090}"
GW_PORT="$(envval GATEWAY_HOST_PORT)";            GW_PORT="${GW_PORT:-4000}"
LF_PORT="$(envval LANGFUSE_HOST_PORT)";           LF_PORT="${LF_PORT:-13000}"
LF_AUTH="$(envval LANGFUSE_PUBLIC_KEY):$(envval LANGFUSE_SECRET_KEY)"
MAX_CALLS="$(envval WARDEN_CLAUDE_MAX_CALLS_PER_5H)"; MAX_CALLS="${MAX_CALLS:-50}"

failed=0
pass() { printf 'PASS  %s\n' "$1"; }
fail() { printf 'FAIL  %s\n' "$1"; [ -n "${2:-}" ] && printf '      %s\n' "$2"; failed=1; }
check() { # check <name> <cmd...>
  local name="$1"; shift
  local out
  if out="$("$@" 2>&1)"; then pass "$name"; else fail "$name" "$(printf '%s' "$out" | tail -n3)"; fi
}
http_code() { curl -s -o /dev/null -w '%{http_code}' --max-time 10 "$@"; }
ready() { [ "$(http_code "$1")" = 200 ]; }

# Gateway virtual keys (written by make bootstrap-gateway).
gwkey() {
  local f line
  for f in .env.local gateway-keys.local; do
    [ -f "$f" ] || continue
    line="$(grep -E "^LITELLM_KEY_$1=" "$f" | tail -n1 || true)"
    [ -n "$line" ] && { printf '%s' "${line#*=}"; return; }
  done
}

echo "== 1. runtime"
check "make check-runtime" make -s check-runtime

echo "== 2. readiness"
check "api        /readyz"              ready "http://127.0.0.1:$API_PORT/readyz"
check "firewall   /readyz"              ready "http://127.0.0.1:$FW_PORT/readyz"
ms_ready() {
  local body code
  body="$(mktemp)"
  code="$(curl -s -o "$body" -w '%{http_code}' --max-time 10 "http://127.0.0.1:$MS_PORT/readyz")"
  if [ "$code" = 200 ]; then rm -f "$body"; return 0; fi
  if grep -q "no approved model" "$body"; then
    echo "hint: no approved model yet; see README section 'Approve the local models' (extractor: warden-models add-role llama3.1:latest extractor)"
  fi
  rm -f "$body"; return 1
}
check "model-srv  /readyz"              ms_ready
check "gateway    /health/readiness"    ready "http://127.0.0.1:$GW_PORT/health/readiness"
check "langfuse   /api/public/health"   ready "http://127.0.0.1:$LF_PORT/api/public/health"

echo "== 3. migrations"
mig_status() {
  local out; out="$("${COMPOSE[@]}" run --rm -T migrate status 2>&1)" || { echo "$out"; return 1; }
  echo "$out" | grep -E '^Pending: 0$' >/dev/null || { echo "$out"; return 1; }
}
check "dbmate: no pending migrations" mig_status

echo "== 4. trace spans api -> firewall in Langfuse"
trace_check() {
  local resp tid obs deadline
  resp="$(curl -s --max-time 15 -X POST "http://127.0.0.1:$API_PORT/v1/debug/trace")" || { echo "api unreachable"; return 1; }
  tid="$(printf '%s' "$resp" | python3 -c 'import sys,json; print(json.load(sys.stdin)["trace_id"])' 2>/dev/null)" \
    || { echo "bad response: $resp"; return 1; }
  if [ -z "$tid" ] || [ "$tid" = 00000000000000000000000000000000 ]; then
    echo "trace_id is all zeros: Langfuse is disabled in api (blank LANGFUSE_* in .env?)"; return 1
  fi
  deadline=$((SECONDS + 30))
  while [ "$SECONDS" -lt "$deadline" ]; do
    obs="$(curl -s --max-time 10 -u "$LF_AUTH" "http://127.0.0.1:$LF_PORT/api/public/observations?traceId=$tid&limit=100" \
      | python3 -c '
import sys, json
d = json.load(sys.stdin).get("data", [])
print(" ".join(sorted({o.get("metadata", {}).get("resourceAttributes", {}).get("service.name", "?") for o in d})))' 2>/dev/null)"
    case " $obs " in *" warden-api "*) case " $obs " in *" warden-firewall "*) return 0;; esac;; esac
    sleep 2
  done
  echo "trace $tid: services seen in 30s: ${obs:-none} (want warden-api and warden-firewall)"; return 1
}
check "trace $(printf 'has warden-api + warden-firewall observations')" trace_check

echo "== 5. planner call through gateway (one real Claude call)"
planner_check() {
  local key out
  key="$(gwkey PLANNER)"; [ -n "$key" ] || { echo "no LITELLM_KEY_PLANNER (run make bootstrap-gateway)"; return 1; }
  out="$(curl -s --max-time 120 "http://127.0.0.1:$GW_PORT/v1/chat/completions" \
    -H "Authorization: Bearer $key" -H 'Content-Type: application/json' \
    -d '{"model":"planner","max_tokens":32,"metadata":{"max_conf":"internal"},"messages":[{"role":"user","content":"Reply with the single word: ok"}]}')"
  printf '%s' "$out" | python3 -c '
import sys, json
c = json.load(sys.stdin)["choices"][0]["message"]["content"]
sys.exit(0 if c and c.strip() else 1)' 2>/dev/null || { echo "$out" | head -c 400; return 1; }
}
check "planner returns content" planner_check

echo "== 6. usage cap -> 429 BUDGET_EXCEEDED"
redis() { "${COMPOSE[@]}" exec -T redis redis-cli "$@"; }
KEY=warden:claude:calls
SAVED="$(mktemp)"
saved_ok=0 # set only after the snapshot of real usage succeeded; never DEL the key before that
restore_calls() {
  [ "$saved_ok" = 1 ] || { rm -f "$SAVED"; return 0; }
  redis DEL "$KEY" >/dev/null
  if [ -s "$SAVED" ]; then # lines alternate member, score
    local args=() member score
    while IFS= read -r member && IFS= read -r score; do args+=("$score" "$member"); done <"$SAVED"
    redis ZADD "$KEY" "${args[@]}" >/dev/null
  fi
  rm -f "$SAVED"
  saved_ok=0
}
trap restore_calls EXIT
cap_check() {
  local key now args=() i code body
  key="$(gwkey PLANNER)"; [ -n "$key" ] || { echo "no LITELLM_KEY_PLANNER"; return 1; }
  redis ZRANGE "$KEY" 0 -1 WITHSCORES >"$SAVED" || return 1  # real usage history, restored on exit
  saved_ok=1
  redis DEL "$KEY" >/dev/null
  now="$(python3 -c 'import time; print(time.time())')"
  for ((i = 0; i < MAX_CALLS; i++)); do args+=("$now" "smoke-$i"); done
  redis ZADD "$KEY" "${args[@]}" >/dev/null
  body="$(mktemp)"
  code="$(curl -s -o "$body" -w '%{http_code}' --max-time 30 "http://127.0.0.1:$GW_PORT/v1/chat/completions" \
    -H "Authorization: Bearer $key" -H 'Content-Type: application/json' \
    -d '{"model":"planner","metadata":{"max_conf":"internal"},"messages":[{"role":"user","content":"hi"}]}')"
  local ok=0
  [ "$code" = 429 ] && grep -q BUDGET_EXCEEDED "$body" && ok=1
  [ "$ok" = 1 ] || { echo "HTTP $code: $(head -c 300 "$body")"; }
  rm -f "$body"
  restore_calls
  [ "$ok" = 1 ]
}
check "over-cap planner -> 429 BUDGET_EXCEEDED" cap_check

echo "== 7. extractor with tools -> 403 TOOLS_NOT_ALLOWED"
tools_check() {
  local key code body
  key="$(gwkey EXTRACTOR)"; [ -n "$key" ] || { echo "no LITELLM_KEY_EXTRACTOR"; return 1; }
  body="$(mktemp)"
  code="$(curl -s -o "$body" -w '%{http_code}' --max-time 30 "http://127.0.0.1:$GW_PORT/v1/chat/completions" \
    -H "Authorization: Bearer $key" -H 'Content-Type: application/json' \
    -d '{"model":"extractor","messages":[{"role":"user","content":"hi"}],"tools":[{"type":"function","function":{"name":"f","parameters":{"type":"object","properties":{}}}}]}')"
  if [ "$code" = 403 ] && grep -q TOOLS_NOT_ALLOWED "$body"; then rm -f "$body"; return 0; fi
  echo "HTTP $code: $(head -c 300 "$body")"; rm -f "$body"; return 1
}
check "extractor + tools -> 403 TOOLS_NOT_ALLOWED" tools_check

echo "== 8. local routes via model-serving (role-based routing, no Claude calls)"
local_post() { # local_post <key-name> <path> <json>; prints "<http_code> <body>"
  local key body code
  key="$(gwkey "$1")"; [ -n "$key" ] || { echo "no LITELLM_KEY_$1"; return 1; }
  body="$(mktemp)"
  code="$(curl -s -o "$body" -w '%{http_code}' --max-time 120 "http://127.0.0.1:$GW_PORT$2" \
    -H "Authorization: Bearer $key" -H 'Content-Type: application/json' -d "$3")"
  printf '%s ' "$code"; cat "$body"; rm -f "$body"
}
planner_local_check() {
  local out
  out="$(local_post PLANNER_LOCAL /v1/chat/completions \
    '{"model":"planner-local","max_tokens":16,"messages":[{"role":"user","content":"Reply with: ok"}]}')" || { echo "$out"; return 1; }
  printf '%s' "${out#* }" | python3 -c '
import sys, json
c = json.load(sys.stdin)["choices"][0]["message"]["content"]
sys.exit(0 if c and c.strip() else 1)' 2>/dev/null || { echo "$out" | head -c 400; return 1; }
}
check "planner-local returns content (approved planner_local model)" planner_local_check
embedder_check() {
  local out
  out="$(local_post EMBEDDER /v1/embeddings '{"model":"embedder","input":"smoke test"}')" || { echo "$out"; return 1; }
  printf '%s' "${out#* }" | python3 -c '
import sys, json
sys.exit(0 if len(json.load(sys.stdin)["data"][0]["embedding"]) == 768 else 1)' 2>/dev/null || { echo "$out" | head -c 400; return 1; }
}
check "embedder returns 768 dims" embedder_check
# The extractor (llama3.1, bar 0.88, ADR-0026) must be approved: the local `extractor` route answers
# a json_schema request with valid JSON. The route is local only (gateway config has no Claude
# route or fallback for it); needs `warden-models add-role llama3.1:latest extractor` once.
extractor_check() {
  local out
  out="$(local_post EXTRACTOR /v1/chat/completions '{"model":"extractor","max_tokens":64,"messages":[{"role":"user","content":"Extract the city from: I live in Paris."}],"response_format":{"type":"json_schema","json_schema":{"name":"x","schema":{"type":"object","properties":{"city":{"type":"string"}},"required":["city"]}}}}')" || { echo "$out"; return 1; }
  case "$out" in 200\ *) ;; *) echo "$out" | head -c 400; return 1;; esac
  printf '%s' "${out#* }" | python3 -c '
import sys, json
c = json.load(sys.stdin)["choices"][0]["message"]["content"]
json.loads(c)' 2>/dev/null || { echo "$out" | head -c 400; return 1; }
}
check "extractor answers locally with schema-valid JSON (approved, never Claude)" extractor_check

echo
if [ "$failed" = 0 ]; then echo "SMOKE: all checks passed"; else echo "SMOKE: FAILED"; fi
exit "$failed"
