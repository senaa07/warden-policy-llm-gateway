-- migrate:up
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- One row per step of a run (docs/superpowers/specs/2026-12-19-message-broker-design.md): who may
-- work on it, with a lease. Only ids and stage names, never content. The table is new and empty, so
-- the foreign key is added valid in this same migration (instant; rule 6).
CREATE TABLE run_steps (
  run_id      TEXT NOT NULL REFERENCES runs (id) ON DELETE CASCADE,
  seq         INT NOT NULL CHECK (seq >= 1),
  stage       TEXT NOT NULL CHECK (stage IN ('control','plan','tool','extract','notice')),
  status      TEXT NOT NULL CHECK (status IN ('ready','working','done','dead')),
  attempts    INT NOT NULL DEFAULT 0,
  owner       UUID,
  lease_until TIMESTAMPTZ,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
  hinted_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
  ended_at    TIMESTAMPTZ,
  started_at  TIMESTAMPTZ,
  finished_at TIMESTAMPTZ,
  PRIMARY KEY (run_id, seq)
);
-- at most one live step per run: two executions of one run at the same time are impossible
CREATE UNIQUE INDEX run_steps_one_live ON run_steps (run_id) WHERE status IN ('ready', 'working');
CREATE INDEX run_steps_dead_unended ON run_steps (finished_at) WHERE status = 'dead' AND ended_at IS NULL;

-- migrate:down
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- Live steps are lost; their runs are ended by the next start (no step, no checkpoint that goes on).
DROP TABLE IF EXISTS run_steps;
