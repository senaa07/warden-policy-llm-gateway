#!/usr/bin/env bash
# Migration round trip on a throwaway Postgres container (never the compose database): apply every
# migration, add rows the M4 down migration must delete (sandbox rows with proxy egress events),
# roll the group_rules, settings, drop_group_approvers, M5 run_events, M5 auth, M5 rag, M5 org and M4 migrations back, check what is left, and apply them again.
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

# roll back every migration newer than group_rules_hardening, whatever their number
newer_down() {
	while [ "$(psql -c 'SELECT max(version) FROM schema_migrations')" != 20261222000005 ]; do dbmate down; done
}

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

# A `working` run event (run_events is append-only): rolling its migration back must keep the row,
# not delete it. Every run after this point is removed once the round trip is over.
psql <<'SQL'
INSERT INTO principals (id, kind, name) VALUES ('migw-u', 'user', 'u'), ('migw-a', 'agent', 'a');
INSERT INTO policy_bundles (id, name, version, rego_uri, data_json, sha256, created_by) VALUES ('migw-b', 'migw', '1', 'x', '{}', '\x00', 'migw-u');
INSERT INTO agents (id, owner_id, purpose, policy_bundle_id, gateway_key_alias) VALUES ('migw-a', 'migw-u', 'p', 'migw-b', 'k');
INSERT INTO runs (id, agent_id, user_id, policy_bundle_sha, status, queued_query, ended_at)
VALUES ('migw-r', 'migw-a', 'migw-u', '\x00', 'completed', '\x0102', now());
INSERT INTO run_events (run_id, seq, kind, decision, tool, step) VALUES ('migw-r', 1, 'working', 'plan', NULL, 1);
SQL

# Rule-based groups: roll the migration back, put the four documents back with the people they named
# (and a chunk), then migrate. A person as reader of any other document stops it with a clear message;
# without it the four are rewritten to groups, down restores the people, and up again.
newer_down; dbmate down; dbmate down # group_rules_hardening, group_rules
psql <<'SQL'
INSERT INTO documents (id, source, uri, title, confidentiality, readers, integrity, sha256, path) VALUES
 ('mig-d1', 'wiki', 'rag://d1', 't', 'internal', '{dana,maya}', 'trusted', '\x00', 'finance/payroll-totals-2026.md'),
 ('mig-d2', 'wiki', 'rag://d2', 't', 'internal', '{maya,dana,hana}', 'trusted', '\x00', 'leadership/ma-pipeline.md'),
 ('mig-d3', 'wiki', 'rag://d3', 't', 'internal', '{dana,maya,group:legal}', 'trusted', '\x00', 'finance/audit-findings-2025.md'),
 ('mig-d4', 'wiki', 'rag://d4', 't', 'internal', '{group:hr,maya}', 'trusted', '\x00', 'hr/review-calibration-2026.md'),
 ('mig-d5', 'wiki', 'rag://d5', 't', 'internal', '{priya}', 'trusted', '\x00', 'other/person.md');
INSERT INTO chunks (id, document_id, ordinal, content, embedding, confidentiality, readers, integrity)
 VALUES ('mig-c1', 'mig-d1', 0, 't', array_fill(0::real, ARRAY[768])::vector, 'internal', '{dana,maya}', 'trusted');
SQL
# an existing group of one of the new ids stops the migration (its members would gain the documents)
psql -c "INSERT INTO principals (id, kind, name) VALUES ('group:ceo', 'group', 'old ceo')"
out=$(dbmate up 2>&1) && { echo "an existing group:ceo must stop the migration" >&2; exit 1; }
echo "$out" | grep -q "cannot migrate: group:ceo already exist" || { echo "the refusal must name the group: $out" >&2; exit 1; }
psql -c "DELETE FROM principals WHERE id = 'group:ceo'"
out=$(dbmate up 2>&1) && { echo "a person reader on another document must stop the migration" >&2; exit 1; }
echo "$out" | grep -q "cannot migrate" || { echo "the refusal must say why: $out" >&2; exit 1; }
[ "$(psql -c "SELECT to_regclass('group_rules') IS NULL")" = t ] || { echo "a refused migration left group_rules" >&2; exit 1; }
psql -c "DELETE FROM documents WHERE id = 'mig-d5'"
dbmate up
[ "$(psql -c "SELECT readers FROM documents WHERE id = 'mig-d3'")" = "{group:finance-leadership,group:legal,group:ceo}" ] || { echo "audit findings not rewritten" >&2; exit 1; }
[ "$(psql -c "SELECT readers FROM chunks WHERE id = 'mig-c1'")" = "{group:finance-leadership,group:ceo}" ] || { echo "chunk not rewritten" >&2; exit 1; }
[ "$(psql -c "SELECT string_agg(member_id, ',' ORDER BY group_id) FROM group_members WHERE group_id IN ('group:ceo','group:finance-leadership','group:legal-leadership')")" = "maya,dana,hana" ] || { echo "rule-based memberships wrong" >&2; exit 1; }
if psql -c "UPDATE documents SET readers = '{dana}' WHERE id = 'mig-d1'" >/dev/null 2>&1; then echo "a person reader must be refused" >&2; exit 1; fi
# hardening (new CHECK: public alone) is part of the round trip
dbmate up
if psql -c "UPDATE documents SET readers = '{public,group:hr}' WHERE id = 'mig-d4'" >/dev/null 2>&1; then echo "public mixed with others must be refused" >&2; exit 1; fi
# down is refused when a document's readers changed after the up (no guessing), and when other rules exist
psql -c "UPDATE documents SET readers = '{group:ceo}' WHERE id = 'mig-d2'"
newer_down; dbmate down # hardening
out=$(dbmate down 2>&1) && { echo "down must refuse changed readers" >&2; exit 1; }
echo "$out" | grep -q "cannot roll back: readers of leadership/ma-pipeline.md" || { echo "down must say why: $out" >&2; exit 1; }
psql -c "UPDATE documents SET readers = '{group:finance-leadership,group:legal-leadership,group:ceo}' WHERE id = 'mig-d2'"
psql -c "INSERT INTO principals (id, kind, name) VALUES ('group:mig-x', 'group', 'x')" -c "INSERT INTO group_rules VALUES ('group:mig-x', '{group:hr,group:legal}')"
out=$(dbmate down 2>&1) && { echo "down must refuse other rules" >&2; exit 1; }
echo "$out" | grep -q "other rule-based groups" || { echo "down must say why: $out" >&2; exit 1; }
psql -c "DELETE FROM group_rules WHERE group_id = 'group:mig-x'" -c "DELETE FROM principals WHERE id = 'group:mig-x'"
dbmate down
[ "$(psql -c "SELECT readers FROM documents WHERE id = 'mig-d2'")" = "{maya,dana,hana}" ] || { echo "down must restore the people" >&2; exit 1; }
[ "$(psql -c "SELECT count(*) FROM principals WHERE id IN ('group:ceo','group:finance-leadership','group:legal-leadership')")" = 0 ] || { echo "down left the new groups" >&2; exit 1; }
dbmate up; dbmate up
psql -c "DELETE FROM chunks WHERE id = 'mig-c1'; DELETE FROM documents WHERE id LIKE 'mig-d%'"
echo "rule-based groups: refuses an unknown person reader, rewrites the four documents, down restores them: ok"

# value_parents: its down copies the parent arrays back into value_lineage before it drops them
psql <<'SQL'
INSERT INTO "values" (id, run_id, producer_kind, integrity, confidentiality, readers, value_type, inline_content, content_sha256, expires_at, content_len, parents)
SELECT id, 'migw-r', 'tool_output', 'trusted', 'public', '{public}', 'text', '\x00', '\x00', now(), 1, p::text[]
FROM (VALUES ('migw-v1', '{}'), ('migw-v2', '{}'), ('migw-v3', '{migw-v1,migw-v2}')) t (id, p);
SQL

for m in capability_tokens_live_run_idx value_parents rag_scale guided_actions runs_restricted_from plans_skills_default_validate plans_skills_default run_steps_worked runs_live_idx run_events_one_per_step_idx runs_wipe_sealed_question run_events_working_validate run_events_working tool_calls_started_backfill tool_calls_started run_events_step run_steps group_rules_hardening group_rules runs_cached_from run_queue cache_outbox settings drop_group_approvers run_events m5_auth rag m5_org annotation_hash egress_event_reason m4_sandboxes; do
	dbmate down
	if [ "$m" = value_parents ]; then
		[ "$(psql -c "SELECT string_agg(child_id || '>' || parent_id, ',' ORDER BY parent_id) FROM value_lineage WHERE child_id LIKE 'migw-%'")" = "migw-v3>migw-v1,migw-v3>migw-v2" ] || { echo "value_parents down lost lineage links" >&2; exit 1; }
		psql -c "DELETE FROM value_lineage WHERE child_id LIKE 'migw-%'" -c "DELETE FROM \"values\" WHERE id LIKE 'migw-%'"
	fi
done
left=$(psql -c "SELECT (SELECT count(*) FROM egress_events) || ',' || (SELECT count(*) FROM sandbox_executions) || ',' || (SELECT count(*) FROM pg_roles WHERE rolname = 'warden_sandboxmgr')")
[ "$left" = "0,0,0" ] || { echo "after the down migrations: egress_events,sandbox_executions,role = $left, want 0,0,0" >&2; exit 1; }
echo "rolled back M4 with egress rows present: ok"

dbmate up
psql -c "DELETE FROM runs WHERE id = 'migw-r'" -c "DELETE FROM agents WHERE id = 'migw-a'" -c "DELETE FROM policy_bundles WHERE id = 'migw-b'" -c "DELETE FROM principals WHERE id LIKE 'migw-%'"
echo "re-applied: $(psql -c 'SELECT count(*) FROM schema_migrations') migrations, profiles: $(psql -c "SELECT string_agg(id, ',' ORDER BY id) FROM sandbox_profiles WHERE id IN ('tool-readonly','tool-egress','code-exec')")"
echo "migration round trip ok"

# make migrate: one runner at a time (a held lock refuses a second), a dump before applying, nothing
# pending means no dump.
export MIGRATE_PSQL="docker exec -i $pg psql -U postgres -d warden"
export MIGRATE_DUMP="docker exec -i $pg pg_dump -U postgres -Fc warden"
export MIGRATE_DBMATE="docker run --rm --network $net -v $PWD/db:/db:ro -e DATABASE_URL=$url ghcr.io/amacneil/dbmate:2.39.0 --no-dump-schema"
bk=$(mktemp -d)
export MIGRATE_BACKUP_DIR="$bk"
pending=25
for _ in $(seq $pending); do dbmate down; done # capability_tokens_live_run_idx, value_parents, rag_scale, guided_actions, runs_restricted_from, plans_skills_default_validate, plans_skills_default, run_steps_worked, runs_live_idx, run_events_one_per_step_idx, runs_wipe_sealed_question, run_events_working_validate, run_events_working, tool_calls_started_backfill, tool_calls_started, run_events_step, run_steps, group_rules_hardening, group_rules, runs_cached_from, run_queue, cache_outbox, settings, drop_group_approvers and run_events (which adds a table)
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
# make db-restore: back to the dump (taken with those migrations pending) in a recreated database, so what the
# migration added is gone; then migrate forward again. A safety dump of the current database is kept.
export MIGRATE_ADMIN_PSQL="docker exec -i $pg psql -U postgres -d postgres -v ON_ERROR_STOP=1"
export MIGRATE_RESTORE="docker exec -i $pg pg_restore -U postgres -d warden --single-transaction --exit-on-error"
export MIGRATE_DB_OWNER=postgres
dump=$(ls "$bk"/warden-2*.dump)
./scripts/db_restore.sh "$dump" >/dev/null
ls "$bk"/warden-prerestore-*.dump >/dev/null
[ "$(dbmate status | sed -n 's/^Pending: *//p')" = "$pending" ] || { echo "after db-restore the dump's migration must be pending again" >&2; exit 1; }
[ "$(psql -c "SELECT to_regclass('run_events') IS NULL")" = t ] || { echo "db-restore left the table the migration added" >&2; exit 1; }
./scripts/migrate.sh >/dev/null
dbmate status --exit-code >/dev/null
# A dump taken while the api runs can hold open runs: waiting (with a sealed question), in the middle of a
# step, or at an approval. After a restore they must not go on (they may have finished since): they end
# failed, the question is wiped, the live step is dead, an ended row is left alone. A dump from before the column existed (the one restored above) has nothing to do.
psql <<'SQL'
INSERT INTO principals (id, kind, name) VALUES ('mig-u', 'user', 'u'), ('mig-a', 'agent', 'a');
INSERT INTO policy_bundles (id, name, version, rego_uri, data_json, sha256, created_by) VALUES ('mig-b', 'mig', '1', 'x', '{}', '\x00', 'mig-u');
INSERT INTO agents (id, owner_id, purpose, policy_bundle_id, gateway_key_alias) VALUES ('mig-a', 'mig-u', 'p', 'mig-b', 'k');
INSERT INTO runs (id, agent_id, user_id, policy_bundle_sha, status, queued_query, queued_at)
VALUES ('mig-q1', 'mig-a', 'mig-u', '\x00', 'queued', '\x0102', now()), ('mig-q2', 'mig-a', 'mig-u', '\x00', 'queued', '\x03', now());
INSERT INTO runs (id, agent_id, user_id, policy_bundle_sha, status, ended_at)
VALUES ('mig-done', 'mig-a', 'mig-u', '\x00', 'completed', now()), ('mig-q3', 'mig-a', 'mig-u', '\x00', 'running', NULL),
 ('mig-q4', 'mig-a', 'mig-u', '\x00', 'waiting_approval', NULL);
INSERT INTO run_steps (run_id, seq, stage, status) VALUES ('mig-q3', 1, 'control', 'done'), ('mig-q3', 2, 'tool', 'ready');
SQL
docker exec -i "$pg" pg_dump -U postgres -Fc warden >"$bk/with-queued.dump"
psql -c "DELETE FROM run_steps WHERE run_id LIKE 'mig-%'" -c "DELETE FROM runs WHERE id LIKE 'mig-%'" -c "DELETE FROM agents WHERE id = 'mig-a'" -c "DELETE FROM policy_bundles WHERE id = 'mig-b'" -c "DELETE FROM principals WHERE id LIKE 'mig-%'"
export MIGRATE_PSQL="docker exec -i $pg psql -U postgres -d warden"
./scripts/db_restore.sh "$bk/with-queued.dump" >/dev/null
[ "$(psql -c "SELECT string_agg(id || ':' || status::text || ':' || coalesce(error, '-') || ':' || (queued_query IS NULL)::text || ':' || (ended_at IS NOT NULL)::text, ',' ORDER BY id) FROM runs WHERE id LIKE 'mig-%'")" = "mig-done:completed:-:true:true,mig-q1:failed:RUN_INTERRUPTED:true:true,mig-q2:failed:RUN_INTERRUPTED:true:true,mig-q3:failed:RUN_INTERRUPTED:true:true,mig-q4:failed:RUN_INTERRUPTED:true:true" ] \
	|| { echo "db-restore must end every open run as RUN_INTERRUPTED and wipe the questions" >&2; exit 1; }
[ "$(psql -c "SELECT string_agg(seq || ':' || status, ',' ORDER BY seq) FROM run_steps WHERE run_id = 'mig-q3'")" = "1:done,2:dead" ] \
	|| { echo "db-restore must end the live step of an open run" >&2; exit 1; }
# a failure of that step is loud and says what to do (never leave waiting runs behind silently)
rc=0; out=$(MIGRATE_PSQL="docker exec -i $pg psql -U postgres -d no_such_db" ./scripts/db_restore.sh "$bk/with-queued.dump" 2>&1) || rc=$?
[ "$rc" != 0 ] && echo "$out" | grep -q "do NOT run make up" || { echo "a failed end of waiting runs must exit non-zero and say not to run make up: rc=$rc $out" >&2; exit 1; }
rm -rf "$bk"
echo "safe migrate ok: refuses a concurrent run, dumps once, no dump when nothing is pending, restore rolls back into a recreated database"
./scripts/check_migrations_immutable.sh --self-test
