-- migrate:up
-- Planner skills selected for a plan (names) and how they were picked (trigger | embedding).
-- Existing rows (M1 and earlier, no skills) get an empty array and a NULL method.
ALTER TABLE plans ADD COLUMN skills TEXT[] NOT NULL DEFAULT '{}';
ALTER TABLE plans ADD COLUMN skills_method TEXT
    CHECK (skills_method IS NULL OR skills_method IN ('trigger', 'embedding'));

-- migrate:down
ALTER TABLE plans DROP COLUMN IF EXISTS skills_method;
ALTER TABLE plans DROP COLUMN IF EXISTS skills;
