#!/usr/bin/env bash
# `make migrate-new NAME=x`: a new migration file with lock and statement timeouts in up and down.
# The timestamp is the UTC clock, or one past the newest existing file when that is later (dbmate
# applies in filename order, and a new migration must sort last).
set -euo pipefail
cd "$(dirname "$0")/.."
name=${1:?usage: make migrate-new NAME=<name>}
case "$name" in *[!a-z0-9_]* | '') echo "NAME must be lowercase letters, digits and _" >&2; exit 1 ;; esac
ts=$(date -u +%Y%m%d%H%M%S)
last=$(ls db/migrations | sed -n 's/^\([0-9]\{14\}\)_.*/\1/p' | sort | tail -n 1)
if [ -n "$last" ] && [ "$last" -ge "$ts" ]; then ts=$((last + 1)); fi
file="db/migrations/${ts}_${name}.sql"
cat >"$file" <<'SQL'
-- migrate:up
-- Rules: docs/runbooks/migrations.md. Inside dbmate's transaction, so SET LOCAL. A file that must run
-- outside one (CREATE INDEX CONCURRENTLY, alone in its file) starts with `-- migrate:up transaction:false`
-- and uses plain SET instead.
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- migrate:down
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';
SQL
echo "$file"
