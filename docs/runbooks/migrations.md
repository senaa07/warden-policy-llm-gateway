# Migrations: rules and steps

Migrations are plain SQL in `db/migrations`, applied by dbmate (ADR-0015). They are all-or-nothing and fail safe, and tests never touch the dev database.

## Rules

1. **One transaction per migration** (the dbmate default). `transaction:false` is only for `CREATE INDEX CONCURRENTLY`, alone in its own file, using plain `SET` instead of `SET LOCAL`.
2. **Single runner.** `make migrate` holds a Postgres session advisory lock (key `7264301`) for the whole run. A second runner exits 3 with "another migration is running".
3. **Timeouts.** `make migrate-new` writes `SET LOCAL lock_timeout = '5s'` and `SET LOCAL statement_timeout = '60s'` into both up and down: a migration that cannot get its lock fails fast instead of queueing behind a long query and blocking every other statement on that table ([postgres.ai: lock_timeout and retries](https://postgres.ai/blog/20210923-zero-downtime-postgres-schema-migrations-lock-timeout-and-retries)).
4. **Backup, then apply.** When migrations are pending, `make migrate` first writes `pg_dump -Fc` to `backups/warden-<UTC>.dump` (gitignored, last 5 kept). Nothing pending: no dump, no apply. Restore: stop the services that use the database, then `make db-restore FILE=backups/<dump>` (`pg_restore --clean --if-exists --single-transaction`).
5. **Expand, migrate, contract** for renames, drops and type changes: add the new shape and keep the old working (expand), move the data and the readers, and only then remove the old shape (contract) in a later migration ([GoCardless: zero-downtime Postgres migrations](https://gocardless.com/blog/zero-downtime-postgres-migrations-the-hard-parts/)). A drop in the same migration as the last reader is only fine when nothing reads the old shape.
6. **New constraints** are added `NOT VALID` and then `VALIDATE CONSTRAINT` (the second step takes a weaker lock).
7. **Backfills** are in their own, batched migration, never mixed with a schema change.
8. **Every up has an honest down** that really restores the previous schema (data that cannot come back is said so in a comment). `make test-migrations` rolls back and re-applies.
9. **IF NOT EXISTS** for cluster-wide objects (roles such as `warden_sandboxmgr`): a second database in the same cluster (`warden_test`) runs the same migrations.
10. **Reference data only in migrations** (roles, groups, org structure that the code relies on). Demo users' credentials come from the seed (`make ui-users`, `make test-db`), never from a migration.
11. **Never edit a merged migration.** `scripts/check_migrations_immutable.sh` (in `make lint` and CI) fails when a file that exists on `origin/dev` is modified, deleted or renamed. Fix forward with a new migration.

## Steps

1. `make migrate-new NAME=<what>` (the new file sorts after every existing one).
2. Write up and down. Keep the timeout lines.
3. `make test-migrations` (up, down, up on a throwaway container; also checks safe migrate and the immutability check).
4. `make test-db` (applies it to `warden_test`), then the tests: `make test`, `make test-integration`, `make test-integration-py`.
5. Merge.
6. `make migrate` on the dev database.

## Test database

`warden_test` lives in the compose Postgres and is built only from `db/migrations`, plus the 14 org users' credentials from the seed (a fixed throwaway password; this is a test database). `make test-db` creates it if missing and applies what is pending (a second run does nothing); `make test-db-reset` drops and rebuilds it. `make test-integration` (Go) and `make test-integration-py` depend on it. Integration tests default to it through `WARDEN_TEST_DATABASE_URL`; CI keeps its own fresh database. The live suites (`make test-live`, `test-sandbox`, `test-scenarios`) drive the running stack and so use the dev database.
