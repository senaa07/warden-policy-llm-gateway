#!/usr/bin/env bash
# Safe `make migrate` for the dev database: one runner at a time, a dump before anything is applied.
#
#   1. Single runner: a Postgres session advisory lock (key 7264301, "warden-migrate") is held for the
#      whole run by a background psql session (it is ended on exit). A second runner exits with
#      "another migration is running" instead of waiting or racing.
#   2. Backup: when migrations are pending, `pg_dump -Fc` to backups/warden-<UTC timestamp>.dump
#      (gitignored; the last 5 are kept). Nothing pending means no dump and no apply.
#   3. Apply with dbmate (one transaction per migration).
# Restore with `make db-restore FILE=backups/<dump>`; see docs/runbooks/migrations.md.
#
# The three commands are overridable so scripts/test_migrations.sh can run this against a throwaway
# container: MIGRATE_PSQL (psql as the owner), MIGRATE_DUMP (pg_dump -Fc to stdout),
# MIGRATE_DBMATE (dbmate with the database URL; a subcommand is appended).
set -euo pipefail
cd "$(dirname "$0")/.."
KEY=7264301
COMPOSE=${COMPOSE:-docker compose --env-file env.example}
PSQL=${MIGRATE_PSQL:-"$COMPOSE exec -T postgres psql -U warden -d warden"}
DUMP=${MIGRATE_DUMP:-"$COMPOSE exec -T postgres pg_dump -U warden -Fc warden"}
DBMATE=${MIGRATE_DBMATE:-"$COMPOSE run --rm migrate --wait"}
BACKUPS=${MIGRATE_BACKUP_DIR:-backups}

if [ -z "${MIGRATE_PSQL:-}" ]; then $COMPOSE up -d --wait postgres >/dev/null; fi

out=$(mktemp)
lock_pid=
backend=
release() {
	# the sleeping session would otherwise outlive us (the server notices a closed client late);
	# only our own backend is ended, never another runner's
	[ -z "$backend" ] || $PSQL -Atq -c "SELECT pg_terminate_backend($backend)" >/dev/null 2>&1 || true
	[ -z "$lock_pid" ] || kill "$lock_pid" 2>/dev/null || true
	rm -f "$out"
}
trap release EXIT

# The session idles in a shell sleep, not in a running statement: a statement would hold a snapshot, and
# CREATE INDEX CONCURRENTLY waits for every older snapshot, so it would wait for this script for ever.
# (After release the sleep ends by itself within the hour.)
$PSQL -Atq -c "SELECT pg_try_advisory_lock($KEY), pg_backend_pid()" -c '\! sleep 3600' >"$out" 2>&1 &
lock_pid=$!
line=
for _ in $(seq 1 100); do
	line=$(head -n 1 "$out" 2>/dev/null || true)
	[ -n "$line" ] && break
	sleep 0.1
done
got=${line%%|*}
backend=${line##*|}
case "$backend" in '' | *[!0-9]*) backend= ;; esac
case "$got" in
t) ;;
f)
	echo "another migration is running (advisory lock $KEY is held); try again when it has finished" >&2
	exit 3
	;;
*)
	echo "could not take the migration lock: ${line:-no answer from postgres}" >&2
	exit 1
	;;
esac

pending=$($DBMATE status | sed -n 's/^Pending: *//p' | tr -d '[:space:]')
case "$pending" in
'' | *[!0-9]*)
	echo "could not read the pending count from dbmate status" >&2
	exit 1
	;;
esac
if [ "$pending" = 0 ]; then
	echo "no pending migrations"
	exit 0
fi

mkdir -p "$BACKUPS"
file="$BACKUPS/warden-$(date -u +%Y%m%dT%H%M%SZ).dump"
if ! $DUMP >"$file.part"; then
	rm -f "$file.part"
	echo "backup failed: nothing was applied" >&2
	exit 1
fi
mv "$file.part" "$file"
# keep the last 5 dumps
# shellcheck disable=SC2012
ls -t "$BACKUPS"/warden-2*.dump | tail -n +6 | while read -r old; do rm -f "$old"; done
echo "backup: $file ($pending pending migration(s)); restore with: make db-restore FILE=$file"

$DBMATE up
