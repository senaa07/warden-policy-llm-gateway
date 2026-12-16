-- migrate:up
-- Retention job (M2 Task 9, design 6.4): when a value expires its content is removed (inline_content
-- nulled, or the S3 object deleted) but the row, its label and its lineage stay. content_expired_at
-- marks a value whose content has been removed; the old check demanded content on every row.
ALTER TABLE "values" ADD COLUMN content_expired_at TIMESTAMPTZ;
ALTER TABLE "values" DROP CONSTRAINT values_check;
ALTER TABLE "values" ADD CONSTRAINT values_content_present
    CHECK (inline_content IS NOT NULL OR content_uri IS NOT NULL OR content_expired_at IS NOT NULL);
-- The sweep scans for expired rows whose content is still stored.
CREATE INDEX values_retention_pending ON "values" (expires_at) WHERE content_expired_at IS NULL;

-- migrate:down
DROP INDEX IF EXISTS values_retention_pending;
ALTER TABLE "values" DROP CONSTRAINT IF EXISTS values_content_present;
-- Fails (on purpose) while any value has had its content removed: that content cannot come back.
ALTER TABLE "values" ADD CONSTRAINT values_check CHECK (inline_content IS NOT NULL OR content_uri IS NOT NULL);
ALTER TABLE "values" DROP COLUMN IF EXISTS content_expired_at;
