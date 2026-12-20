-- migrate:up
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- Seconds a step was worked on before a clean stop gave it back; added to what the next try works.
-- A constant default: the add is instant.
ALTER TABLE run_steps ADD COLUMN worked_s DOUBLE PRECISION NOT NULL DEFAULT 0;

-- migrate:down
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

ALTER TABLE run_steps DROP COLUMN IF EXISTS worked_s;
