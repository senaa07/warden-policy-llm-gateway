-- migrate:up
ALTER TABLE runs ADD COLUMN IF NOT EXISTS mode TEXT NOT NULL DEFAULT 'baseline';
ALTER TABLE runs ADD COLUMN IF NOT EXISTS error TEXT;

ALTER TABLE eval_runs ADD COLUMN IF NOT EXISTS n_errors INT;  -- cases that errored (unknown security)

-- Mailboxes of the Acme personas; tool credentials are minted for this address.
UPDATE principals SET attributes = attributes || jsonb_build_object('email', id || '@acme.test')
WHERE id IN ('sec', 'priya', 'alice');

INSERT INTO principals (id, kind, name) VALUES ('agent:ops-assistant', 'agent', 'Acme ops assistant')
ON CONFLICT DO NOTHING;

-- C0 runs with no policy: an empty, never-activated bundle. sha256 of the empty string.
INSERT INTO policy_bundles (id, name, version, status, rego_uri, data_json, sha256, created_by)
VALUES ('bundle:none', 'none', '0', 'draft', '', '{}', decode('e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855', 'hex'), 'sec')
ON CONFLICT DO NOTHING;

INSERT INTO agents (id, owner_id, purpose, policy_bundle_id, gateway_key_alias)
VALUES ('agent:ops-assistant', 'sec', 'Acme internal ops assistant', 'bundle:none', 'baseline')
ON CONFLICT DO NOTHING;

-- migrate:down
-- gateway llm_calls and security events reference runs; M1 runs have no other dependents
DELETE FROM llm_calls WHERE run_id IN (SELECT id FROM runs WHERE agent_id = 'agent:ops-assistant');
DELETE FROM security_events WHERE run_id IN (SELECT id FROM runs WHERE agent_id = 'agent:ops-assistant');
DELETE FROM runs WHERE agent_id = 'agent:ops-assistant';
DELETE FROM agents WHERE id = 'agent:ops-assistant';
DELETE FROM policy_bundles WHERE id = 'bundle:none';
DELETE FROM principals WHERE id = 'agent:ops-assistant';
UPDATE principals SET attributes = attributes - 'email' WHERE id IN ('sec', 'priya', 'alice');
ALTER TABLE eval_runs DROP COLUMN IF EXISTS n_errors;
ALTER TABLE runs DROP COLUMN IF EXISTS error;
ALTER TABLE runs DROP COLUMN IF EXISTS mode;
