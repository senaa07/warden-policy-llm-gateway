-- migrate:up
ALTER TABLE model_benchmarks ADD COLUMN latency_p95_ms NUMERIC(10, 2);

-- Principals referenced by model approvals and the dev personas; ids are stable across installs.
INSERT INTO principals (id, kind, name) VALUES
    ('sec', 'user', 'sec'),
    ('priya', 'user', 'priya'),
    ('alice', 'user', 'alice')
ON CONFLICT DO NOTHING;

-- migrate:down
DELETE FROM principals WHERE id IN ('sec', 'priya', 'alice');
ALTER TABLE model_benchmarks DROP COLUMN IF EXISTS latency_p95_ms;
