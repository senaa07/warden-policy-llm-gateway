-- migrate:up
-- Which process drives a run's graph. The api's startup sweep ends only the runs it owns
-- ('api'); the eval harness drives its own runs in a separate process ('eval').
ALTER TABLE runs ADD COLUMN driver TEXT NOT NULL DEFAULT 'api' CHECK (driver IN ('api', 'eval'));

-- migrate:down
ALTER TABLE runs DROP COLUMN IF EXISTS driver;
