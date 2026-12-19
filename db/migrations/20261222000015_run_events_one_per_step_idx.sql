-- migrate:up transaction:false
-- One step writes one event of a kind (see run_events_step). Built without blocking writes. This is
-- the only statement of the file: dbmate sends a file's statements as one message, and Postgres runs
-- a multi-statement message in one transaction, where CONCURRENTLY is refused (so no SET/RESET here;
-- the build takes no lock that blocks writes). A failed build leaves an INVALID index: DROP INDEX it
-- before retrying (docs/runbooks/migrations.md).
CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS run_events_one_per_step
    ON run_events (run_id, step, kind) WHERE step IS NOT NULL;

-- migrate:down transaction:false
DROP INDEX CONCURRENTLY IF EXISTS run_events_one_per_step;
