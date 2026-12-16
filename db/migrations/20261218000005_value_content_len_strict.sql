-- migrate:up
-- 20261218000003's check evaluates to NULL (passes) when content_len is NULL on a live row, so new
-- rows without a length were accepted. A live value must have a length; only removed content
-- (content_expired_at set) may lack one. NOT VALID: pre-M3 rows are left as they are.
ALTER TABLE "values" DROP CONSTRAINT IF EXISTS values_content_len_set;
ALTER TABLE "values" ADD CONSTRAINT values_content_len_set
    CHECK ((content_len IS NOT NULL AND content_len >= 0) OR content_expired_at IS NOT NULL) NOT VALID;

-- migrate:down
ALTER TABLE "values" DROP CONSTRAINT IF EXISTS values_content_len_set;
ALTER TABLE "values" ADD CONSTRAINT values_content_len_set
    CHECK (content_len >= 0 OR content_expired_at IS NOT NULL) NOT VALID;
