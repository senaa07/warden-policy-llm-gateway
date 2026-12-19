-- migrate:up
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- Approver eligibility is the `approver` role (principals.attributes.roles), checked literally by the
-- firewall and the api. group:approvers granted nothing (it was only the addressee shown on an approval)
-- and could drift from the role, so it goes: approvals are addressed to the role. Expand and contract
-- in one migration is fine here because nothing reads the group for authorization.
-- requested_from is now a role marker, not a principal, so its foreign key goes. The constraints are
-- added NOT VALID and validated in the same transaction, which a runbook rule says gains nothing on a big
-- table; here the tables are tiny (docs/runbooks/migrations.md rule 6).
ALTER TABLE approvals DROP CONSTRAINT approvals_requested_from_fkey;
UPDATE approvals SET requested_from = 'role:approver' WHERE requested_from = 'group:approvers';
ALTER TABLE approvals ADD CONSTRAINT approvals_requested_from_role CHECK (requested_from LIKE 'role:%') NOT VALID;
ALTER TABLE approvals VALIDATE CONSTRAINT approvals_requested_from_role;
DELETE FROM group_members WHERE group_id = 'group:approvers';
DELETE FROM principals WHERE id = 'group:approvers';

-- Reserved ids: `public` is the universal reader token and `$user` becomes the run user's id, so a user
-- called public would widen every output readable by "$user" to everyone. No user may be named like a
-- reader token, a service caller, or carry a group:/role:/agent:/service: prefix. The same list is
-- refused by the admin api (warden_api.web.admin_users.RESERVED_IDS).
ALTER TABLE principals ADD CONSTRAINT principals_id_not_reserved CHECK (
    id NOT IN ('public', 'system', 'anonymous', 'everyone', 'api', 'cli', 'egress', 'adapter',
               'sandboxmgr', 'gateway', 'notifier', 'firewall', 'warden')
    AND id NOT LIKE 'role:%'
    AND (kind <> 'user' OR (id NOT LIKE 'group:%' AND id NOT LIKE 'agent:%' AND id NOT LIKE 'service:%'))
) NOT VALID;
ALTER TABLE principals VALIDATE CONSTRAINT principals_id_not_reserved;

-- migrate:down
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

ALTER TABLE principals DROP CONSTRAINT principals_id_not_reserved;
-- The group and its members come back: every approver-role user (the same five as the seed: alice, dana,
-- george, hana, sec). Anything an admin changed in the meantime is not reconstructed.
INSERT INTO principals (id, kind, name) VALUES ('group:approvers', 'group', 'Approvers') ON CONFLICT DO NOTHING;
INSERT INTO group_members (group_id, member_id)
SELECT 'group:approvers', id FROM principals
WHERE kind = 'user' AND attributes->'roles' @> '"approver"'::jsonb
ON CONFLICT DO NOTHING;
ALTER TABLE approvals DROP CONSTRAINT approvals_requested_from_role;
UPDATE approvals SET requested_from = 'group:approvers' WHERE requested_from = 'role:approver';
ALTER TABLE approvals ADD CONSTRAINT approvals_requested_from_fkey FOREIGN KEY (requested_from) REFERENCES principals(id) NOT VALID;
ALTER TABLE approvals VALIDATE CONSTRAINT approvals_requested_from_fkey;
