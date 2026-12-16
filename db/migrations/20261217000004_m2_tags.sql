-- migrate:up
-- Data tags and the HR group (M2 Task 8). A value's own tags live in "values".tags; the effective
-- tags are the union over its lineage. group:hr reads the HR fields (salary); sec is its seed member.
ALTER TABLE "values" ADD COLUMN tags TEXT[] NOT NULL DEFAULT '{}';

INSERT INTO principals (id, kind, name) VALUES ('group:hr', 'group', 'HR')
ON CONFLICT DO NOTHING;
INSERT INTO group_members (group_id, member_id) VALUES ('group:hr', 'sec')
ON CONFLICT DO NOTHING;

-- migrate:down
DELETE FROM group_members WHERE group_id = 'group:hr';
DELETE FROM principals WHERE id = 'group:hr';
ALTER TABLE "values" DROP COLUMN IF EXISTS tags;
