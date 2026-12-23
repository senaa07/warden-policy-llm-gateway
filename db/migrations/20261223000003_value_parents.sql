-- migrate:up
-- A value's lineage is an array on its row instead of one value_lineage row per parent. Nullable,
-- no default, no backfill: NULL = written before this column, its links are rows in value_lineage
-- (the firewall still running during a deploy writes those, so the table stays). Older firewall code
-- does not read the array: roll this migration back before going back to it.
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';
ALTER TABLE "values" ADD COLUMN parents TEXT[];

-- migrate:down
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';
-- No value may be written between the copy and the drop.
LOCK TABLE "values" IN ACCESS EXCLUSIVE MODE;
INSERT INTO value_lineage (child_id, parent_id)
SELECT id, unnest(parents) FROM "values"
ON CONFLICT DO NOTHING;
ALTER TABLE "values" DROP COLUMN parents;
