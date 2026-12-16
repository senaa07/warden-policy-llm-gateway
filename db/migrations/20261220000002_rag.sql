-- migrate:up
-- M5 labeled RAG (design 4). path is the corpus-relative re-ingest key; embed_model is the model
-- that produced the document's chunk embeddings (query-time embedding must match it). Deleting a
-- document removes its chunks. The GIN index on chunks.readers already exists (init migration,
-- chunks_readers_idx); IF NOT EXISTS keeps this a no-op there and creates it anywhere it is missing.
ALTER TABLE documents ADD COLUMN embed_model TEXT NOT NULL DEFAULT '', ADD COLUMN path TEXT UNIQUE;
ALTER TABLE chunks DROP CONSTRAINT chunks_document_id_fkey,
    ADD CONSTRAINT chunks_document_id_fkey FOREIGN KEY (document_id) REFERENCES documents(id) ON DELETE CASCADE;
CREATE INDEX IF NOT EXISTS chunks_readers_idx ON chunks USING gin (readers);

-- migrate:down
ALTER TABLE chunks DROP CONSTRAINT chunks_document_id_fkey,
    ADD CONSTRAINT chunks_document_id_fkey FOREIGN KEY (document_id) REFERENCES documents(id);
ALTER TABLE documents DROP COLUMN path, DROP COLUMN embed_model;
