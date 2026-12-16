-- migrate:up
-- Byte length of the plaintext content, recorded by the firewall when it stores a value and shown
-- to the planner as `len=` (a system-computed number: the api never reads content to measure it).
-- Rows from before this migration stay NULL (their content is sealed; the length is not
-- recoverable cheaply). NOT VALID enforces the constraint on new rows only.
ALTER TABLE "values" ADD COLUMN content_len BIGINT;
ALTER TABLE "values" ADD CONSTRAINT values_content_len_set
    CHECK (content_len IS NOT NULL AND content_len >= 0) NOT VALID;

-- migrate:down
ALTER TABLE "values" DROP CONSTRAINT IF EXISTS values_content_len_set;
ALTER TABLE "values" DROP COLUMN IF EXISTS content_len;
