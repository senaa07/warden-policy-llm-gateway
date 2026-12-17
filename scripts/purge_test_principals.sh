#!/usr/bin/env bash
# Data fix (docs/runbooks/migrations.md, "Data fixes"): remove the test principals that tests left in
# the DEV database before they ran on warden_test (zz-* users and the firewall tests' user:t-* users).
# They are enabled logins with a password that is committed in the repo, some with the admin role.
#
#   1. pg_dump -Fc to backups/warden-prepurge-<UTC>.dump (restore: make db-restore FILE=...).
#   2. One transaction: delete their sessions, credentials and group memberships, then the principal;
#      a principal that append-only or other rows still reference (runs, approvals, ...) is disabled
#      instead (disabled_at set, no credential, no session), never left as a login.
#   3. Publish warden:labels so every firewall drops its label cache.
# Idempotent: a second run finds nothing to delete and re-disables what is already disabled.
# Never touches the 14 seed users, eval-*, groups or agents. Prefixes: zz-%, user:t-%.
set -euo pipefail
cd "$(dirname "$0")/.."
COMPOSE=${COMPOSE:-docker compose --env-file env.example}
PSQL="$COMPOSE exec -T postgres psql -U warden -d warden -v ON_ERROR_STOP=1"

$COMPOSE up -d --wait postgres >/dev/null
mkdir -p backups
file="backups/warden-prepurge-$(date -u +%Y%m%dT%H%M%SZ).dump"
$COMPOSE exec -T postgres pg_dump -U warden -Fc warden >"$file.part"
mv "$file.part" "$file"
echo "backup: $file"

$PSQL -1 <<'SQL'
CREATE TEMP TABLE doomed ON COMMIT DROP AS
SELECT id FROM principals
WHERE kind = 'user'
  AND (id LIKE 'zz-%' OR id LIKE 'user:t-%')
  AND id NOT IN ('alice','bob','dana','evan','farah','george','hana','ivan','jade','kofi','lena','maya','priya','sec')
  AND id NOT LIKE 'eval-%';

DO $$
DECLARE
  d record; n_found int; n_deleted int := 0; n_disabled int := 0; n_sessions int; n_creds int;
BEGIN
  SELECT count(*) INTO n_found FROM doomed;
  WITH x AS (DELETE FROM user_sessions WHERE principal_id IN (SELECT id FROM doomed) RETURNING 1) SELECT count(*) INTO n_sessions FROM x;
  WITH x AS (DELETE FROM user_credentials WHERE principal_id IN (SELECT id FROM doomed) RETURNING 1) SELECT count(*) INTO n_creds FROM x;
  DELETE FROM group_members WHERE member_id IN (SELECT id FROM doomed);
  FOR d IN SELECT id FROM doomed ORDER BY id LOOP
    BEGIN
      DELETE FROM principals WHERE id = d.id;
      n_deleted := n_deleted + 1;
    EXCEPTION WHEN foreign_key_violation THEN
      UPDATE principals SET disabled_at = COALESCE(disabled_at, now()) WHERE id = d.id;
      n_disabled := n_disabled + 1;
    END;
  END LOOP;
  RAISE NOTICE 'purge: % test principals found, % deleted, % disabled (still referenced), % sessions and % credentials removed',
    n_found, n_deleted, n_disabled, n_sessions, n_creds;
END $$;
SQL

$COMPOSE exec -T redis redis-cli PUBLISH warden:labels changed >/dev/null
echo "published warden:labels"
