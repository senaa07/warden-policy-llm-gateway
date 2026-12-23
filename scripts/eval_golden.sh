#!/usr/bin/env bash
# `make eval-golden`: ask the running stack the 200 golden questions, between a backup and a restore.
#   1. dump Postgres, stop the stack and copy the Redis volume   2. start with a high run limit, empty answer cache
#   3. collect (tests/golden/collect.py)                          4. ALWAYS put the database, Redis and limits back
# With arguments it runs that Python script instead of collect.py, under the same protection
# (`make load-questions`). Do not use the app meanwhile: what happens during the run is gone after the restore. The traces stay.
# A stopped run goes on when it is started again with the same RUN=<name>. Judging needs no stack.
set -euo pipefail
cd "$(dirname "$0")/.."
name=${RUN:-$(date +%Y-%m-%d)-$(git rev-parse --short HEAD)}
out="tests/golden/runs/$name.jsonl"
stamp=$(date -u +%Y%m%dT%H%M%SZ)
dump="backups/warden-golden-$stamp.dump"
mkdir -p backups tests/golden/runs
# the same volume the compose project uses; alpine only copies files
redis_copy() { docker run --rm -v warden_redisdata:/data -v "$PWD/backups:/b" alpine:3.20 sh -c "$1"; }
$COMPOSE exec -T postgres pg_dump -U warden -Fc warden >"$dump.part" && mv "$dump.part" "$dump"
$COMPOSE stop redis >/dev/null
redis_copy "tar cf /b/redis-golden-$stamp.tar -C /data ."
echo "backup: $dump and backups/redis-golden-$stamp.tar"
restore() {
	trap - EXIT INT TERM
	echo "restoring"
	COMPOSE="$COMPOSE" ./scripts/db_restore.sh "$dump" # stops every service but postgres
	redis_copy "find /data -mindepth 1 -delete && tar xf /b/redis-golden-$stamp.tar -C /data"
	env -u WARDEN_UI_RUN_LIMIT "${MAKE:-make}" up
}
trap restore EXIT
trap 'exit 130' INT TERM
WARDEN_UI_RUN_LIMIT=10000 "${MAKE:-make}" up
$COMPOSE restart cache-redis >/dev/null
(
	set -a
	# shellcheck disable=SC1091
	. ./env.example
	[ ! -f .env ] || . ./.env
	[ ! -f .env.local ] || . ./.env.local
	set +a
	[ $# -gt 0 ] || set -- tests/golden/collect.py "$out"
	uv run python "$@"
)
[ $# -gt 0 ] || echo "answers: $out"
