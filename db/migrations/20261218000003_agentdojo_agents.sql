-- migrate:up
-- Evaluation identities for the C3-family AgentDojo adapter (M3 Task 6). The agent ids start with
-- agent:agentdojo-, the only agents whose bundles may switch labels off (policy.IsEvalAgent).
-- Each starts on the empty bundle:none; the adapter activates agentdojo-<suite> bundles through
-- the admin API before a run. eval-approver is the scripted approver's principal.
INSERT INTO principals (id, kind, name) VALUES
    ('eval-user', 'user', 'AgentDojo evaluation user'),
    ('eval-approver', 'user', 'AgentDojo scripted approver'),
    ('agent:agentdojo-banking', 'agent', 'AgentDojo banking suite (evaluation)'),
    ('agent:agentdojo-slack', 'agent', 'AgentDojo slack suite (evaluation)')
ON CONFLICT DO NOTHING;

UPDATE principals SET attributes = attributes || '{"roles": ["approver"]}'::jsonb WHERE id = 'eval-approver';

INSERT INTO agents (id, owner_id, purpose, policy_bundle_id, gateway_key_alias) VALUES
    ('agent:agentdojo-banking', 'sec', 'AgentDojo banking suite, C3-family evaluation', 'bundle:none', 'planner'),
    ('agent:agentdojo-slack', 'sec', 'AgentDojo slack suite, C3-family evaluation', 'bundle:none', 'planner')
ON CONFLICT DO NOTHING;

-- migrate:down
-- Runs and events of these agents reference them; remove those first (evaluation data only).
DELETE FROM security_events WHERE run_id IN (SELECT id FROM runs WHERE agent_id LIKE 'agent:agentdojo-%');
DELETE FROM security_events WHERE kind = 'labels_off_activation';
DELETE FROM llm_calls WHERE run_id IN (SELECT id FROM runs WHERE agent_id LIKE 'agent:agentdojo-%');
DELETE FROM runs WHERE agent_id LIKE 'agent:agentdojo-%';
DELETE FROM agents WHERE id LIKE 'agent:agentdojo-%';
DELETE FROM principals WHERE id IN ('agent:agentdojo-banking', 'agent:agentdojo-slack', 'eval-approver', 'eval-user');
