#!/usr/bin/env bash
# Migration round trip on a throwaway Postgres container (never the compose database): apply every
# migration, add rows the M4 down migration must delete (sandbox rows with proxy egress events),
# roll the settings, drop_group_approvers, M5 run_events, M5 auth, M5 rag, M5 org and M4 migrations back, check what is left, and apply them again.
# Also checks make migrate (single runner, dump before apply) and the immutability check.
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

# the compose `migrate` service only checks: pending migrations make it exit 1, none make it exit 0
rc=0; dbmate --wait status --exit-code >/dev/null 2>&1 || rc=$?
[ "$rc" = 1 ] || { echo "dbmate status --exit-code must exit 1 with migrations pending, got $rc" >&2; exit 1; }
dbmate up
dbmate status --exit-code >/dev/null || { echo "dbmate status --exit-code must exit 0 with nothing pending" >&2; exit 1; }
echo "applied: $(psql -c 'SELECT count(*) FROM schema_migrations')"

psql <<'SQL'
INSERT INTO sandbox_executions (id, profile_id, container_id, image_digest, started_at, run_id, server, network, proxy_secret_hash)
VALUES ('sbx-mig', 'tool-egress', 'c', 'sha256:x', now(), 'run-x', 'mail', 'n', '\x00');
INSERT INTO egress_events (sandbox_execution_id, dest_host, dest_port, allowed, reason)
VALUES ('sbx-mig', 'evil.io', 80, false, 'not_allowlisted'), ('sbx-mig', 'mail.acme.test', 8100, true, 'allowed');
SQL

for m in runs_cached_from run_queue cache_outbox settings drop_group_approvers run_events m5_auth rag m5_org annotation_hash egress_event_reason m4_sandboxes; do dbmate down; done
left=$(psql -c "SELECT (SELECT count(*) FROM egress_events) || ',' || (SELECT count(*) FROM sandbox_executions) || ',' || (SELECT count(*) FROM pg_roles WHERE rolname = 'warden_sandboxmgr')")
[ "$left" = "0,0,0" ] || { echo "after the down migrations: egress_events,sandbox_executions,role = $left, want 0,0,0" >&2; exit 1; }
echo "rolled back M4 with egress rows present: ok"

dbmate up
echo "re-applied: $(psql -c 'SELECT count(*) FROM schema_migrations') migrations, profiles: $(psql -c "SELECT string_agg(id, ',' ORDER BY id) FROM sandbox_profiles WHERE id IN ('tool-readonly','tool-egress','code-exec')")"
echo "migration round trip ok"

# make migrate: one runner at a time (a held lock refuses a second), a dump before applying, nothing
# pending means no dump.
export MIGRATE_PSQL="docker exec -i $pg psql -U postgres -d warden"
export MIGRATE_DUMP="docker exec -i $pg pg_dump -U postgres -Fc warden"
export MIGRATE_DBMATE="docker run --rm --network $net -v $PWD/db:/db:ro -e DATABASE_URL=$url ghcr.io/amacneil/dbmate:2.39.0 --no-dump-schema"
bk=$(mktemp -d)
export MIGRATE_BACKUP_DIR="$bk"
for _ in 1 2 3 4 5 6; do dbmate down; done # six pending: runs_cached_from, run_queue, cache_outbox, settings, drop_group_approvers and run_events (which adds a table)
# a held lock must refuse a second runner (held from a sleeping session: a one-shot psql releases at exit)
docker exec -d "$pg" psql -U postgres -d warden -Atq -c "SELECT pg_advisory_lock(7264301)" -c "SELECT pg_sleep(60)"
sleep 1
rc=0; ./scripts/migrate.sh >/dev/null 2>&1 || rc=$?
[ "$rc" = 3 ] || { echo "migrate.sh must exit 3 (another migration is running) while the lock is held, got $rc" >&2; exit 1; }
docker exec "$pg" psql -U postgres -d warden -Atq -c "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE query LIKE '%pg_sleep(60)%' AND pid <> pg_backend_pid()" >/dev/null
sleep 1
./scripts/migrate.sh
[ "$(ls "$bk" | wc -l | tr -d ' ')" = 1 ] || { echo "make migrate must leave exactly one dump" >&2; exit 1; }
./scripts/migrate.sh | grep -q "no pending migrations"
[ "$(ls "$bk" | wc -l | tr -d ' ')" = 1 ] || { echo "no pending migrations must not dump" >&2; exit 1; }
# make db-restore: back to the dump (taken with 6 migrations pending) in a recreated database, so what the
# migration added is gone; then migrate forward again. A safety dump of the current database is kept.
export MIGRATE_ADMIN_PSQL="docker exec -i $pg psql -U postgres -d postgres -v ON_ERROR_STOP=1"
export MIGRATE_RESTORE="docker exec -i $pg pg_restore -U postgres -d warden --single-transaction --exit-on-error"
export MIGRATE_DB_OWNER=postgres
dump=$(ls "$bk"/warden-2*.dump)
./scripts/db_restore.sh "$dump" >/dev/null
ls "$bk"/warden-prerestore-*.dump >/dev/null
[ "$(dbmate status | sed -n 's/^Pending: *//p')" = 6 ] || { echo "after db-restore the dump's migration must be pending again" >&2; exit 1; }
[ "$(psql -c "SELECT to_regclass('run_events') IS NULL")" = t ] || { echo "db-restore left the table the migration added" >&2; exit 1; }
./scripts/migrate.sh >/dev/null
dbmate status --exit-code >/dev/null
rm -rf "$bk"
echo "safe migrate ok: refuses a concurrent run, dumps once, no dump when nothing is pending, restore rolls back into a recreated database"
./scripts/check_migrations_immutable.sh --self-test
