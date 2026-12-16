-- migrate:up
-- The NOT VALID check from 20261218000001 still fires on every UPDATE of a pre-migration row
-- (content_len NULL), which broke the retention sweep. A value whose content has been removed
-- needs no length, so allow NULL once content_expired_at is set.
ALTER TABLE "values" DROP CONSTRAINT IF EXISTS values_content_len_set;
ALTER TABLE "values" ADD CONSTRAINT values_content_len_set
    CHECK (content_len >= 0 OR content_expired_at IS NOT NULL) NOT VALID;

-- migrate:down
ALTER TABLE "values" DROP CONSTRAINT IF EXISTS values_content_len_set;
ALTER TABLE "values" ADD CONSTRAINT values_content_len_set
    CHECK (content_len IS NOT NULL AND content_len >= 0) NOT VALID;
