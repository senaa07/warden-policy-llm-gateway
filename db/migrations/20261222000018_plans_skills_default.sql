-- migrate:up
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- A question that matches no trigger gets the default skills (method 'default'); the old check refused it
-- and the run ended PLAN_NOT_RECORDED. NOT VALID: no scan under the lock, the next migration validates.
ALTER TABLE plans DROP CONSTRAINT IF EXISTS plans_skills_method_check;
ALTER TABLE plans ADD CONSTRAINT plans_skills_method_check
    CHECK (skills_method IS NULL OR skills_method IN ('trigger', 'embedding', 'default')) NOT VALID;

-- migrate:down
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- Rows written with 'default' stay (NOT VALID does not look at them).
ALTER TABLE plans DROP CONSTRAINT IF EXISTS plans_skills_method_check;
ALTER TABLE plans ADD CONSTRAINT plans_skills_method_check
    CHECK (skills_method IS NULL OR skills_method IN ('trigger', 'embedding')) NOT VALID;
