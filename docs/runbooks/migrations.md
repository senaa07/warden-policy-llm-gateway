# Migrations: rules and steps

Migrations are plain SQL in `db/migrations`, applied by dbmate (ADR-0015). They are all-or-nothing and fail safe, and tests never touch the dev database.

## Rules

1. **One transaction per migration** (the dbmate default). `transaction:false` is only for `CREATE INDEX CONCURRENTLY`, alone in its own file, using plain `SET` instead of `SET LOCAL`.
2. **Single runner.** `make migrate` holds a Postgres session advisory lock (key `7264301`) for the whole run. A second runner exits 3 with "another migration is running".
3. **Timeouts.** `make migrate-new` writes `SET LOCAL lock_timeout = '5s'` and `SET LOCAL statement_timeout = '60s'` into both up and down: a migration that cannot get its lock fails fast instead of queueing behind a long query and blocking every other statement on that table ([postgres.ai: lock_timeout and retries](https://postgres.ai/blog/20210923-zero-downtime-postgres-schema-migrations-lock-timeout-and-retries)).
4. **Backup, then apply.** When migrations are pending, `make migrate` first writes `pg_dump -Fc` to `backups/warden-<UTC>.dump` (gitignored, last 5 kept). Nothing pending: no dump, no apply. `make up` runs `make migrate` first; the compose `migrate` service that every service waits on only *checks* (`dbmate status --exit-code`, exit 1 when something is pending), so the dev database is never migrated without the lock and the dump.
   **Restore** (`make db-restore FILE=backups/<dump>`): stops every service but postgres; writes a safety dump of the current database (`backups/warden-prerestore-<UTC>.dump`, never rotated away); drops and recreates `warden`; runs `pg_restore --single-transaction --exit-on-error` into it. A database that is recreated cannot keep tables a later migration added, which `pg_restore --clean` over the live database would. If the restore fails, `warden` is empty: restore the safety dump the same way. Then `make up` (it migrates forward whatever the dump predates). Redis and the object store are not in the dump.
5. **Expand, migrate, contract** for renames, drops and type changes: add the new shape and keep the old working (expand), move the data and the readers, and only then remove the old shape (contract) in a later migration ([GoCardless: zero-downtime Postgres migrations](https://gocardless.com/blog/zero-downtime-postgres-migrations-the-hard-parts/)). A drop in the same migration as the last reader is only fine when nothing reads the old shape.
6. **New constraints** (CHECK, FOREIGN KEY) are added `NOT VALID` in one migration and validated with `VALIDATE CONSTRAINT` in a **separate, later migration** (its own transaction). `ADD CONSTRAINT ... NOT VALID` holds its strong lock until its transaction commits, so validating in the same transaction scans the table under that lock and gains nothing; `VALIDATE` in its own transaction only needs a weak lock. Small tables where the whole thing is instant may do both at once, and say so in a comment.
7. **Backfills** are in their own, batched migration, never mixed with a schema change.
8. **Every up has an honest down** that really restores the previous schema (data that cannot come back is said so in a comment). `make test-migrations` rolls back and re-applies.
9. **IF NOT EXISTS** for cluster-wide objects (roles such as `warden_sandboxmgr`): a second database in the same cluster (`warden_test`) runs the same migrations.
10. **Reference data only in migrations** (roles, groups, org structure that the code relies on). Demo users' credentials come from the seed (`make ui-users`, `make test-db`), never from a migration.
11. **Never edit a merged migration.** `scripts/check_migrations_immutable.sh` (in `make lint` and CI) fails when a file that exists on `origin/dev` is modified, deleted or renamed. Fix forward with a new migration.

## Gotchas
- `ADD COLUMN ... DEFAULT <constant>` is instant on PG11+ (no rewrite); a volatile default (`now()`, `random()`) or a type change rewrites the table: use expand/contract.
- A failed `CREATE INDEX CONCURRENTLY` leaves an INVALID index: `DROP INDEX` it before retrying.
- A `transaction:false` file uses plain `SET`, which stays on dbmate's connection for the migrations that run after it in the same run: end such a file with `RESET lock_timeout; RESET statement_timeout;`.
- If `make migrate` says "another migration is running" and none is, a killed run left its lock session: `make psql`, then `SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE query LIKE '%pg_sleep(3600)%' AND pid <> pg_backend_pid();`.

## Data fixes

A repair of existing rows (not a schema change) is never typed into `psql`. Take a dump first (`make migrate` writes one only when migrations are pending; otherwise `pg_dump -Fc` into `backups/warden-prepurge-<UTC>.dump` yourself), then run a committed, reviewed script, so the change can be read, repeated and undone from the dump. Append-only tables (`policy_decisions`, `audit_anchors`) are changed only inside one transaction that disables and re-enables their trigger, as `testenv.PurgeRunAudit` does.

Example, 2026-12-17: 43 fabricated audit rows in the dev database, left by tests that ran against it before `warden_test` existed, were purged. The dump `backups/warden-prepurge-*.dump` was taken first and `warden audit verify` confirmed an intact chain afterwards. Tests now run on `warden_test`, and the live suite deletes the runs it creates.

Example, 2026-12-17: 220 test principals (`zz-*` users and the firewall tests' `user:t-*` user) in the dev database, left by tests that ran against it before `warden_test` existed, were live logins with a password committed in the repo (33 had the admin role). `make purge-test-principals` (`scripts/purge_test_principals.sh`) took the dump `backups/warden-prepurge-*.dump`, then in one transaction removed 433 sessions and 210 credentials, deleted 67 principals and disabled the 153 that runs still reference (no login, rows kept), and published `warden:labels`. It is idempotent and never touches the 14 seed users, `eval-*`, groups or agents. No test creates `zz-*` principals on the dev database any more; run the script again if one ever appears.

## Steps

1. `make migrate-new NAME=<what>` (the new file sorts after every existing one).
2. Write up and down. Keep the timeout lines.
3. `make test-migrations` (up, down, up on a throwaway container; also checks safe migrate and the immutability check).
4. `make test-db` (applies it to `warden_test`), then the tests: `make test`, `make test-integration`, `make test-integration-py`.
5. Merge.
6. `make migrate` on the dev database.

## Test database

`warden_test` lives in the compose Postgres and is built only from `db/migrations`, plus the 14 org users' credentials from the seed (a fixed throwaway password; this is a test database). `make test-db` creates it if missing and applies what is pending (a second run does nothing); `make test-db-reset` drops and rebuilds it. `make test-integration` (Go) and `make test-integration-py` depend on it. Integration tests default to it through `WARDEN_TEST_DATABASE_URL`; CI keeps its own fresh database. The live suites (`make test-live`, `test-sandbox`, `test-scenarios`) drive the running stack and so use the dev database.
