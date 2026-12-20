#!/usr/bin/env bash
# `make db-restore FILE=backups/<dump>`: roll the dev database back to a dump taken by `make migrate`.
#
# Restoring over the live database with `pg_restore --clean` cannot undo a migration that added objects
# (a new table that references an old one blocks the DROP; one that does not survives and breaks the
# next migrate). So the database is recreated instead:
#   1. stop every service but postgres (nothing may hold a connection or write meanwhile)
#   2. safety dump of the CURRENT database: backups/warden-prerestore-<UTC>.dump (never rotated away)
#   3. DROP DATABASE warden WITH (FORCE); CREATE DATABASE warden
#   4. pg_restore --single-transaction --exit-on-error (all or nothing; a failure leaves the empty
#      database and the safety dump: restore that one)
# Then `make up` brings the services back (and migrates forward whatever the dump predates).
#   5. end every run that has not ended (failed, RUN_INTERRUPTED, waiting question wiped) and its live step:
#      what was waiting, in the middle of a step or approved in the dump may have gone on afterwards, and
#      `make up` would do it again (a mail sent twice). If this step fails the restore is NOT usable: the
#      script says so and exits non-zero.
# Redis and the object store are not part of the dump.
#
# Overridable for scripts/test_migrations.sh (throwaway container): MIGRATE_ADMIN_PSQL (psql on the
# maintenance database), MIGRATE_PSQL (psql on warden), MIGRATE_DUMP, MIGRATE_RESTORE (pg_restore
# into warden, dump on stdin).
set -euo pipefail
cd "$(dirname "$0")/.."
file=${1:-}
[ -f "$file" ] || { echo "usage: make db-restore FILE=backups/warden-<timestamp>.dump" >&2; exit 1; }
COMPOSE=${COMPOSE:-docker compose --env-file env.example}
ADMIN=${MIGRATE_ADMIN_PSQL:-"$COMPOSE exec -T postgres psql -U warden -d postgres -v ON_ERROR_STOP=1"}
DUMP=${MIGRATE_DUMP:-"$COMPOSE exec -T postgres pg_dump -U warden -Fc warden"}
RESTORE=${MIGRATE_RESTORE:-"$COMPOSE exec -T postgres pg_restore -U warden -d warden --single-transaction --exit-on-error"}
PSQL=${MIGRATE_PSQL:-"$COMPOSE exec -T postgres psql -U warden -d warden"}
BACKUPS=${MIGRATE_BACKUP_DIR:-backups}
OWNER=${MIGRATE_DB_OWNER:-warden}

if [ -z "${MIGRATE_ADMIN_PSQL:-}" ]; then
	# shellcheck disable=SC2046
	$COMPOSE stop $($COMPOSE config --services | grep -vx postgres)
fi
mkdir -p "$BACKUPS"
safety="$BACKUPS/warden-prerestore-$(date -u +%Y%m%dT%H%M%SZ).dump"
$DUMP >"$safety.part" || { rm -f "$safety.part"; echo "safety dump failed: nothing was changed" >&2; exit 1; }
mv "$safety.part" "$safety"
echo "safety dump of the current database: $safety"
$ADMIN -q -c "DROP DATABASE IF EXISTS warden WITH (FORCE)" -c "CREATE DATABASE warden OWNER $OWNER"
if ! $RESTORE <"$file"; then
	echo "restore failed; warden is empty. Restore the safety dump: make db-restore FILE=$safety" >&2
	exit 1
fi
# step 5. A failure here must stop everything: the database holds runs that may have gone on after the dump.
# Both `to_regclass`/column checks are for dumps from before the waiting line or the run steps existed.
end_open_runs() {
	wipe="" # no sealed questions in an older dump
	has=$($PSQL -v ON_ERROR_STOP=1 -At -c "SELECT count(*) FROM information_schema.columns WHERE table_name = 'runs' AND column_name = 'queued_query'") || return 1
	[ "$has" = 1 ] && wipe=", queued_query = NULL"
	$PSQL -v ON_ERROR_STOP=1 -q -c "UPDATE runs SET status = 'failed', error = 'RUN_INTERRUPTED', ended_at = now()$wipe WHERE ended_at IS NULL AND status::text IN ('queued', 'running', 'waiting_approval')" >/dev/null || return 1
	has=$($PSQL -v ON_ERROR_STOP=1 -At -c "SELECT (to_regclass('run_steps') IS NOT NULL)::int") || return 1
	[ "$has" = 1 ] || return 0
	$PSQL -v ON_ERROR_STOP=1 -q -c "UPDATE run_steps SET status = 'dead', ended_at = now() WHERE status IN ('ready', 'working')" >/dev/null
}
if ! end_open_runs; then
	echo "restored, but the open runs of the dump could NOT be ended: do NOT run make up (it would go on with them, and a mail could be sent twice)." >&2
	echo "Fix the database, then run make db-restore FILE=$file again." >&2
	exit 1
fi
echo "restored $file; run make up (it migrates forward whatever the dump predates)"
