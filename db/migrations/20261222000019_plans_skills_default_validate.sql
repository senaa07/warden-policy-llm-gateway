-- migrate:up
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

ALTER TABLE plans VALIDATE CONSTRAINT plans_skills_method_check;

-- migrate:down
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- Nothing to undo: validating a constraint changes no data (the previous down replaces it).
SELECT 1;
