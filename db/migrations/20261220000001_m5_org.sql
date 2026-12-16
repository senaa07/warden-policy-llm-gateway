-- migrate:up
-- M5 test organisation (design 4.1): 14 users, 11 groups. priya, alice and sec keep their ids and
-- roles (20261215000001, 20261217000001); this adds the other 11 users, the groups, the memberships
-- and the members of group:approvers (the approver-role users). Roles live in attributes.roles.
INSERT INTO principals (id, kind, name, attributes) VALUES
    ('evan',   'user', 'evan',   '{"email":"evan@acme.test","title":"Finance Analyst"}'),
    ('dana',   'user', 'dana',   '{"email":"dana@acme.test","title":"CFO","roles":["approver"]}'),
    ('bob',    'user', 'bob',    '{"email":"bob@acme.test","title":"Backend Engineer"}'),
    ('lena',   'user', 'lena',   '{"email":"lena@acme.test","title":"Platform Engineer","roles":["admin"]}'),
    ('farah',  'user', 'farah',  '{"email":"farah@acme.test","title":"HR Partner"}'),
    ('george', 'user', 'george', '{"email":"george@acme.test","title":"Head of HR","roles":["approver"]}'),
    ('hana',   'user', 'hana',   '{"email":"hana@acme.test","title":"Legal Counsel","roles":["approver"]}'),
    ('ivan',   'user', 'ivan',   '{"email":"ivan@acme.test","title":"Sales Rep"}'),
    ('jade',   'user', 'jade',   '{"email":"jade@acme.test","title":"Support Agent"}'),
    ('maya',   'user', 'maya',   '{"email":"maya@acme.test","title":"CEO"}'),
    ('kofi',   'user', 'kofi',   '{"email":"kofi@acme.test","title":"Contractor"}')
ON CONFLICT DO NOTHING;

INSERT INTO principals (id, kind, name) VALUES
    ('group:all-staff',   'group', 'All staff'),
    ('group:finance',     'group', 'Finance'),
    ('group:leadership',  'group', 'Leadership'),
    ('group:engineering', 'group', 'Engineering'),
    ('group:platform',    'group', 'Platform'),
    ('group:hr',          'group', 'HR'),
    ('group:legal',       'group', 'Legal'),
    ('group:sales',       'group', 'Sales'),
    ('group:support',     'group', 'Support'),
    ('group:security',    'group', 'Security'),
    ('group:contractors', 'group', 'Contractors'),
    ('group:approvers',   'group', 'Approvers')
ON CONFLICT DO NOTHING;

INSERT INTO group_members (group_id, member_id) VALUES
    ('group:all-staff', 'priya'), ('group:all-staff', 'evan'), ('group:all-staff', 'dana'),
    ('group:all-staff', 'alice'), ('group:all-staff', 'bob'), ('group:all-staff', 'lena'),
    ('group:all-staff', 'farah'), ('group:all-staff', 'george'), ('group:all-staff', 'hana'),
    ('group:all-staff', 'ivan'), ('group:all-staff', 'jade'), ('group:all-staff', 'maya'),
    ('group:all-staff', 'sec'),
    ('group:finance', 'priya'), ('group:finance', 'evan'), ('group:finance', 'dana'),
    ('group:leadership', 'dana'), ('group:leadership', 'george'), ('group:leadership', 'hana'),
    ('group:leadership', 'maya'),
    ('group:engineering', 'alice'), ('group:engineering', 'bob'), ('group:engineering', 'lena'),
    ('group:platform', 'lena'),
    ('group:hr', 'farah'), ('group:hr', 'george'), ('group:hr', 'sec'),
    ('group:legal', 'hana'),
    ('group:sales', 'ivan'),
    ('group:support', 'jade'),
    ('group:security', 'sec'),
    ('group:contractors', 'kofi'),
    ('group:approvers', 'dana'), ('group:approvers', 'alice'), ('group:approvers', 'george'),
    ('group:approvers', 'hana'), ('group:approvers', 'sec')
ON CONFLICT DO NOTHING;

-- migrate:down
-- Removes only what this migration added. group:hr and group:approvers pre-exist (20261217000004,
-- 20261217000003) and stay, as does the (group:hr, sec) membership.
DELETE FROM group_members WHERE group_id = 'group:approvers';
DELETE FROM group_members WHERE group_id = 'group:hr' AND member_id <> 'sec';
DELETE FROM group_members WHERE group_id IN (
    'group:all-staff', 'group:finance', 'group:leadership', 'group:engineering', 'group:platform',
    'group:legal', 'group:sales', 'group:support', 'group:security', 'group:contractors');
DELETE FROM group_members WHERE member_id IN (
    'evan', 'dana', 'bob', 'lena', 'farah', 'george', 'hana', 'ivan', 'jade', 'maya', 'kofi');
DELETE FROM principals p WHERE p.id IN (
    'group:all-staff', 'group:finance', 'group:leadership', 'group:engineering', 'group:platform',
    'group:legal', 'group:sales', 'group:support', 'group:security', 'group:contractors')
  AND NOT EXISTS (SELECT 1 FROM approvals a WHERE a.requested_from = p.id);
DELETE FROM principals p WHERE p.id IN (
    'evan', 'dana', 'bob', 'lena', 'farah', 'george', 'hana', 'ivan', 'jade', 'maya', 'kofi')
  AND NOT EXISTS (SELECT 1 FROM approvals a WHERE a.requested_from = p.id);
