-- migrate:up
-- The full effective annotation of a tool (its per-tool block plus the server's executor, profile,
-- image and egress allowlist) as canonical JSON and its sha256. Sync compares the hash, so a change
-- of any security setting the pipeline reads from the annotations needs a review like a changed
-- definition; the pipeline refuses an approved tool whose live annotation hash differs.
-- NULL on rows written before this migration: the next sync adopts the current annotation.
ALTER TABLE tool_definitions ADD COLUMN annotation JSONB, ADD COLUMN annotation_sha256 BYTEA;

-- migrate:down
ALTER TABLE tool_definitions DROP COLUMN annotation, DROP COLUMN annotation_sha256;
