-- migrate:up
-- chunk_size: the words per chunk a document was stored with (RAG_CHUNK_SIZE). NULL = before this
-- column: the next `make rag-ingest` chunks and embeds the document again.
SET LOCAL lock_timeout = '5s';
ALTER TABLE documents ADD COLUMN chunk_size INT;
-- Every search asks "is a live document embedded with another model?": without this it reads all documents.
CREATE INDEX documents_embed_model_idx ON documents (embed_model) WHERE deleted_at IS NULL;

-- migrate:down
SET LOCAL lock_timeout = '5s';
DROP INDEX IF EXISTS documents_embed_model_idx;
ALTER TABLE documents DROP COLUMN IF EXISTS chunk_size;
