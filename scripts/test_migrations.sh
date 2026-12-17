#!/usr/bin/env bash
# Migration round trip on a throwaway Postgres container (never the compose database): apply every
# migration, add rows the M4 down migration must delete (sandbox rows with proxy egress events),
# roll the M5 run_events, M5 auth, M5 rag, M5 org and M4 migrations back, check what is left, and apply them again.
# warden_sandboxmgr is a cluster-wide role, which is why this does not use a scratch database in
# the compose cluster. Needs docker; run with `make test-migrations`.
set -euo pipefail
cd "$(dirname "$0")/.."
export DOCKER_CONTEXT="${DOCKER_CONTEXT:-colima}"
suffix="migtest-$$"
net="warden-$suffix"
pg="warden-pg-$suffix"
url="postgres://postgres:migtest@$pg:5432/warden?sslmode=disable"
cleanup() { docker rm -f "$pg" >/dev/null 2>&1 || true; docker network rm "$net" >/dev/null 2>&1 || true; }
trap cleanup EXIT

docker network create "$net" >/dev/null
docker run -d --name "$pg" --network "$net" -e POSTGRES_PASSWORD=migtest -e POSTGRES_DB=warden \
	pgvector/pgvector:pg16 >/dev/null
dbmate() { docker run --rm --network "$net" -v "$PWD/db:/db:ro" -e DATABASE_URL="$url" ghcr.io/amacneil/dbmate:2.39.0 --no-dump-schema "$@"; }
psql() { docker exec -i "$pg" psql -U postgres -d warden -v ON_ERROR_STOP=1 -At "$@"; }

dbmate --wait up
echo "applied: $(psql -c 'SELECT count(*) FROM schema_migrations')"

psql <<'SQL'
INSERT INTO sandbox_executions (id, profile_id, container_id, image_digest, started_at, run_id, server, network, proxy_secret_hash)
VALUES ('sbx-mig', 'tool-egress', 'c', 'sha256:x', now(), 'run-x', 'mail', 'n', '\x00');
INSERT INTO egress_events (sandbox_execution_id, dest_host, dest_port, allowed, reason)
VALUES ('sbx-mig', 'evil.io', 80, false, 'not_allowlisted'), ('sbx-mig', 'mail.acme.test', 8100, true, 'allowed');
SQL

for m in run_events m5_auth rag m5_org annotation_hash egress_event_reason m4_sandboxes; do dbmate down; done
left=$(psql -c "SELECT (SELECT count(*) FROM egress_events) || ',' || (SELECT count(*) FROM sandbox_executions) || ',' || (SELECT count(*) FROM pg_roles WHERE rolname = 'warden_sandboxmgr')")
[ "$left" = "0,0,0" ] || { echo "after the down migrations: egress_events,sandbox_executions,role = $left, want 0,0,0" >&2; exit 1; }
echo "rolled back M4 with egress rows present: ok"

dbmate up
echo "re-applied: $(psql -c 'SELECT count(*) FROM schema_migrations') migrations, profiles: $(psql -c "SELECT string_agg(id, ',' ORDER BY id) FROM sandbox_profiles WHERE id IN ('tool-readonly','tool-egress','code-exec')")"
echo "migration round trip ok"
