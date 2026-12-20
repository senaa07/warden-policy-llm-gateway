-- migrate:up
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- Rule-based groups (docs/superpowers/specs/2026-12-19-rule-based-groups-design.md): a group whose members
-- are the people who are in ALL of the groups it requires. The membership rows stay in group_members, so
-- every reader check (SQL, Go, Rego, UI) works unchanged. No document names a person any more.
--
-- Meaning of "in all required groups": a DIRECT row in group_members for each required group, and the
-- required group enabled (disabled_at IS NULL). Nested groups: the firewall expands readers recursively
-- (values.ExpandReaders) but the api's principals_of reads one level, so a group inside a group would mean
-- two things. Supported: group_members rows whose member is a person; refused (here, in the database):
-- a group as a member of a rule-based group or of a group a rule requires, and a rule that requires a
-- group that already has a group as a member. Everything else is as before.
CREATE TABLE group_rules (
    group_id TEXT PRIMARY KEY REFERENCES principals(id),
    requires TEXT[] NOT NULL CHECK (cardinality(requires) >= 2 AND array_position(requires, NULL) IS NULL)
);

-- One serial order for every change that can alter a rule-based membership. Two transactions that add
-- the same person to finance and to leadership each see only their own row until they commit; without
-- this each would conclude "not in both". The lock is taken in a BEFORE STATEMENT trigger, so before the
-- statement has locked any row (no lock-order cycle between membership writers), and it is held to
-- commit, so the next writer's recomputation (a fresh snapshot per statement) sees the committed row.
-- Changes are rare, so one global lock rather than one per person. Under REPEATABLE READ or SERIALIZABLE
-- the snapshot would predate the lock and the argument fails, so those levels are refused (fail closed).
CREATE FUNCTION group_rules_lock() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'group membership changes need READ COMMITTED' USING ERRCODE = 'invalid_transaction_state';
    END IF;
    PERFORM pg_advisory_xact_lock(hashtext('warden-group-rules'));
    RETURN NULL;
END
$$;

-- Does this person qualify for this rule-based group right now?
CREATE FUNCTION group_rules_qualifies(p_member TEXT, p_requires TEXT[]) RETURNS boolean
LANGUAGE sql STABLE AS $$
    SELECT (SELECT count(DISTINCT gm.group_id) FROM group_members gm JOIN principals g ON g.id = gm.group_id
             WHERE gm.member_id = p_member AND gm.group_id = ANY (p_requires) AND g.disabled_at IS NULL)
           = cardinality(p_requires)
$$;

-- Bring the rule-based rows of these people in line with the rules. Only the rows of rule-based groups
-- are touched. The inserts and deletes fire the group_members triggers again; that pass finds nothing to do.
CREATE FUNCTION group_rules_sync_people(p_people TEXT[]) RETURNS void LANGUAGE plpgsql AS $$
BEGIN
    DELETE FROM group_members gm USING group_rules r
     WHERE gm.group_id = r.group_id AND gm.member_id = ANY (p_people)
       AND NOT group_rules_qualifies(gm.member_id, r.requires);
    INSERT INTO group_members (group_id, member_id)
    SELECT r.group_id, m.id FROM group_rules r, principals m
     WHERE m.id = ANY (p_people) AND m.kind <> 'group' AND group_rules_qualifies(m.id, r.requires)
    ON CONFLICT DO NOTHING;
END
$$;

-- Whole groups: a rule added, changed or removed. A group without a rule has no automatic members, so
-- the rows of a group that stopped being rule-based are removed (access never outlives its rule).
CREATE FUNCTION group_rules_sync_groups(p_groups TEXT[]) RETURNS void LANGUAGE plpgsql AS $$
BEGIN
    DELETE FROM group_members gm WHERE gm.group_id = ANY (p_groups)
       AND NOT EXISTS (SELECT 1 FROM group_rules r WHERE r.group_id = gm.group_id
                        AND group_rules_qualifies(gm.member_id, r.requires));
    INSERT INTO group_members (group_id, member_id)
    SELECT r.group_id, m.id FROM group_rules r, principals m
     WHERE r.group_id = ANY (p_groups) AND m.kind <> 'group' AND group_rules_qualifies(m.id, r.requires)
    ON CONFLICT DO NOTHING;
END
$$;

-- ---------------------------------------------------------------------------------------------------
-- group_members. How a direct edit is told apart from the recomputation and from cascades: nothing is
-- flagged (a session flag could be set by anyone). After every statement the rows of rule-based groups
-- that the statement touched are checked against the rule itself: an inserted row must be one the rule
-- yields, a deleted row must be one it no longer yields. The recomputation only writes rows of that kind,
-- so it passes; so does one statement that deletes all of a person's rows (a deleted person, the purge
-- script), because afterwards the person qualifies for nothing. A hand-made insert for someone who does
-- not qualify, or a delete of the row of someone who still does, is refused. UPDATE of a rule-based row
-- is always refused; TRUNCATE empties every group, which no rule can contradict.
-- ---------------------------------------------------------------------------------------------------
CREATE FUNCTION group_members_after_insert() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM new_rows) THEN RETURN NULL; END IF; -- a statement that changed nothing ends the recursion
    IF EXISTS (SELECT 1 FROM new_rows n JOIN principals m ON m.id = n.member_id
                WHERE m.kind = 'group' AND (EXISTS (SELECT 1 FROM group_rules r WHERE r.group_id = n.group_id
                       OR n.group_id = ANY (r.requires)))) THEN
        RAISE EXCEPTION 'a group cannot be a member of a rule-based group or of a group a rule requires'
            USING ERRCODE = 'check_violation';
    END IF;
    IF EXISTS (SELECT 1 FROM new_rows n JOIN group_rules r ON r.group_id = n.group_id
                WHERE NOT group_rules_qualifies(n.member_id, r.requires)) THEN
        RAISE EXCEPTION 'membership of a rule-based group follows from its rule and cannot be edited directly'
            USING ERRCODE = 'check_violation';
    END IF;
    PERFORM group_rules_sync_people(ARRAY(SELECT DISTINCT member_id FROM new_rows));
    RETURN NULL;
END
$$;

CREATE FUNCTION group_members_after_update() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM new_rows) THEN RETURN NULL; END IF;
    IF EXISTS (SELECT 1 FROM old_rows o JOIN group_rules r ON r.group_id = o.group_id)
       OR EXISTS (SELECT 1 FROM new_rows n JOIN group_rules r ON r.group_id = n.group_id) THEN
        RAISE EXCEPTION 'membership of a rule-based group follows from its rule and cannot be edited directly'
            USING ERRCODE = 'check_violation';
    END IF;
    IF EXISTS (SELECT 1 FROM new_rows n JOIN principals m ON m.id = n.member_id
                WHERE m.kind = 'group' AND EXISTS (SELECT 1 FROM group_rules r WHERE n.group_id = ANY (r.requires))) THEN
        RAISE EXCEPTION 'a group cannot be a member of a rule-based group or of a group a rule requires'
            USING ERRCODE = 'check_violation';
    END IF;
    PERFORM group_rules_sync_people(ARRAY(SELECT member_id FROM old_rows UNION SELECT member_id FROM new_rows));
    RETURN NULL;
END
$$;

CREATE FUNCTION group_members_after_delete() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM old_rows) THEN RETURN NULL; END IF; -- a statement that changed nothing ends the recursion
    IF EXISTS (SELECT 1 FROM old_rows o JOIN group_rules r ON r.group_id = o.group_id
                WHERE group_rules_qualifies(o.member_id, r.requires)) THEN
        RAISE EXCEPTION 'membership of a rule-based group follows from its rule and cannot be edited directly'
            USING ERRCODE = 'check_violation';
    END IF;
    PERFORM group_rules_sync_people(ARRAY(SELECT DISTINCT member_id FROM old_rows));
    RETURN NULL;
END
$$;

-- tg names sort so that the lock trigger fires before the others of the same event (BEFORE vs AFTER anyway)
CREATE TRIGGER group_members_a_lock BEFORE INSERT OR UPDATE OR DELETE OR TRUNCATE ON group_members
    FOR EACH STATEMENT EXECUTE FUNCTION group_rules_lock();
CREATE TRIGGER group_members_rules_ins AFTER INSERT ON group_members
    REFERENCING NEW TABLE AS new_rows FOR EACH STATEMENT EXECUTE FUNCTION group_members_after_insert();
CREATE TRIGGER group_members_rules_upd AFTER UPDATE ON group_members
    REFERENCING OLD TABLE AS old_rows NEW TABLE AS new_rows FOR EACH STATEMENT EXECUTE FUNCTION group_members_after_update();
CREATE TRIGGER group_members_rules_del AFTER DELETE ON group_members
    REFERENCING OLD TABLE AS old_rows FOR EACH STATEMENT EXECUTE FUNCTION group_members_after_delete();

-- ---------------------------------------------------------------------------------------------------
-- group_rules: a rule is valid or refused. Unknown group, a person instead of a group, a duplicate, a
-- rule-based group inside a rule (no chains, no cycles), a rule on a group that another rule requires,
-- and nested groups are refused. TRUNCATE is refused (the old rule-based groups could not be found).
-- ---------------------------------------------------------------------------------------------------
CREATE FUNCTION group_rules_validate() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM principals WHERE id = NEW.group_id AND kind = 'group') THEN
        RAISE EXCEPTION 'rule-based group % is not a group', NEW.group_id USING ERRCODE = 'check_violation';
    END IF;
    IF (SELECT count(DISTINCT x) FROM unnest(NEW.requires) x) <> cardinality(NEW.requires) THEN
        RAISE EXCEPTION 'a rule cannot require the same group twice' USING ERRCODE = 'check_violation';
    END IF;
    IF (SELECT count(*) FROM principals WHERE kind = 'group' AND id = ANY (NEW.requires)) <> cardinality(NEW.requires) THEN
        RAISE EXCEPTION 'a rule can only require existing groups' USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.group_id = ANY (NEW.requires) THEN
        RAISE EXCEPTION 'a rule cannot require its own group' USING ERRCODE = 'check_violation';
    END IF;
    IF EXISTS (SELECT 1 FROM group_rules r WHERE r.group_id = ANY (NEW.requires) AND r.group_id <> NEW.group_id) THEN
        RAISE EXCEPTION 'a rule cannot require a rule-based group' USING ERRCODE = 'check_violation';
    END IF;
    IF EXISTS (SELECT 1 FROM group_rules r WHERE NEW.group_id = ANY (r.requires)) THEN
        RAISE EXCEPTION 'a group that a rule requires cannot become rule-based' USING ERRCODE = 'check_violation';
    END IF;
    IF EXISTS (SELECT 1 FROM group_members gm JOIN principals m ON m.id = gm.member_id
                WHERE m.kind = 'group' AND (gm.group_id = ANY (NEW.requires) OR gm.group_id = NEW.group_id)) THEN
        RAISE EXCEPTION 'nested groups are not supported in rules' USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END
$$;

CREATE FUNCTION group_rules_after() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        PERFORM group_rules_sync_groups(ARRAY(SELECT group_id FROM new_rows));
    ELSIF TG_OP = 'DELETE' THEN
        PERFORM group_rules_sync_groups(ARRAY(SELECT group_id FROM old_rows));
    ELSE
        PERFORM group_rules_sync_groups(ARRAY(SELECT group_id FROM old_rows UNION SELECT group_id FROM new_rows));
    END IF;
    RETURN NULL;
END
$$;

CREATE FUNCTION group_rules_no_truncate() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'delete the rules instead of truncating group_rules' USING ERRCODE = 'feature_not_supported';
END
$$;

CREATE TRIGGER group_rules_a_lock BEFORE INSERT OR UPDATE OR DELETE ON group_rules
    FOR EACH STATEMENT EXECUTE FUNCTION group_rules_lock();
CREATE TRIGGER group_rules_b_valid BEFORE INSERT OR UPDATE ON group_rules
    FOR EACH ROW EXECUTE FUNCTION group_rules_validate();
CREATE TRIGGER group_rules_no_truncate BEFORE TRUNCATE ON group_rules
    FOR EACH STATEMENT EXECUTE FUNCTION group_rules_no_truncate();
CREATE TRIGGER group_rules_ins AFTER INSERT ON group_rules
    REFERENCING NEW TABLE AS new_rows FOR EACH STATEMENT EXECUTE FUNCTION group_rules_after();
CREATE TRIGGER group_rules_upd AFTER UPDATE ON group_rules
    REFERENCING OLD TABLE AS old_rows NEW TABLE AS new_rows FOR EACH STATEMENT EXECUTE FUNCTION group_rules_after();
CREATE TRIGGER group_rules_del AFTER DELETE ON group_rules
    REFERENCING OLD TABLE AS old_rows FOR EACH STATEMENT EXECUTE FUNCTION group_rules_after();
CREATE TRIGGER cache_outbox_org_group_rules AFTER INSERT OR UPDATE OR DELETE OR TRUNCATE ON group_rules
    FOR EACH STATEMENT EXECUTE FUNCTION cache_outbox_bump('org');

-- ---------------------------------------------------------------------------------------------------
-- principals: a required group cannot be deleted while a rule needs it, and disabling or enabling it
-- recomputes the rule-based groups that require it (a disabled group counts for nothing).
-- ---------------------------------------------------------------------------------------------------
CREATE FUNCTION principals_group_rules_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF EXISTS (SELECT 1 FROM group_rules r WHERE OLD.id = ANY (r.requires)) THEN
        RAISE EXCEPTION 'group % is required by a rule', OLD.id USING ERRCODE = 'foreign_key_violation';
    END IF;
    RETURN OLD;
END
$$;

CREATE FUNCTION principals_group_rules_after() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    PERFORM group_rules_sync_people(ARRAY(
        SELECT gm.member_id FROM group_members gm
         WHERE gm.group_id IN (SELECT n.id FROM new_rows n JOIN old_rows o ON o.id = n.id
                                WHERE (o.disabled_at IS NULL) <> (n.disabled_at IS NULL))));
    RETURN NULL;
END
$$;

CREATE TRIGGER principals_a_lock BEFORE UPDATE OF disabled_at ON principals
    FOR EACH STATEMENT EXECUTE FUNCTION group_rules_lock();
CREATE TRIGGER principals_group_rules_guard BEFORE DELETE ON principals
    FOR EACH ROW EXECUTE FUNCTION principals_group_rules_guard();
CREATE TRIGGER principals_group_rules_after AFTER UPDATE ON principals
    REFERENCING OLD TABLE AS old_rows NEW TABLE AS new_rows FOR EACH STATEMENT EXECUTE FUNCTION principals_group_rules_after();

-- ---------------------------------------------------------------------------------------------------
-- Data: the groups, the rules, the CEO, then the four documents that named people.
-- ---------------------------------------------------------------------------------------------------
-- These three ids must be free: an existing group of that name would give its members the four documents.
DO $$
DECLARE taken text;
BEGIN
    SELECT string_agg(id, ', ') INTO taken FROM principals
     WHERE id IN ('group:finance-leadership', 'group:legal-leadership', 'group:ceo');
    IF taken IS NOT NULL THEN
        RAISE EXCEPTION 'cannot migrate: % already exist(s). Rename or remove them first: this migration creates these groups with its own members.', taken;
    END IF;
END
$$;
INSERT INTO principals (id, kind, name) VALUES
    ('group:finance-leadership', 'group', 'Finance leadership (finance and leadership)'),
    ('group:legal-leadership',   'group', 'Legal leadership (legal and leadership)'),
    ('group:ceo',                'group', 'CEO');
INSERT INTO group_members (group_id, member_id) VALUES ('group:ceo', 'maya');
INSERT INTO group_rules (group_id, requires) VALUES
    ('group:finance-leadership', ARRAY['group:finance', 'group:leadership']),
    ('group:legal-leadership',   ARRAY['group:legal', 'group:leadership']);

-- A person as a reader of any document other than the four known ones is not guessed at: stop here.
DO $$
DECLARE bad text;
BEGIN
    SELECT string_agg(x.id, ', ') INTO bad FROM (
        SELECT d.id FROM documents d WHERE EXISTS (SELECT 1 FROM unnest(d.readers) r
            WHERE r IS NULL OR NOT (r = 'public' OR r ~ '^group:[^[:space:]]+$'))
          AND COALESCE(d.path, d.id) NOT IN ('finance/payroll-totals-2026.md', 'leadership/ma-pipeline.md',
              'finance/audit-findings-2025.md', 'hr/review-calibration-2026.md')
        UNION
        SELECT c.id FROM chunks c JOIN documents d ON d.id = c.document_id
         WHERE EXISTS (SELECT 1 FROM unnest(c.readers) r
            WHERE r IS NULL OR NOT (r = 'public' OR r ~ '^group:[^[:space:]]+$'))
          AND COALESCE(d.path, d.id) NOT IN ('finance/payroll-totals-2026.md', 'leadership/ma-pipeline.md',
              'finance/audit-findings-2025.md', 'hr/review-calibration-2026.md')
        UNION
        SELECT d.id FROM documents d WHERE cardinality(d.readers) = 0
    ) x;
    IF bad IS NOT NULL THEN
        RAISE EXCEPTION 'cannot migrate: documents or chunks name a person (or have no readers) other than the four known documents: %. Change them to groups, then run again.', bad;
    END IF;
END
$$;

-- Each of the four documents must have exactly the readers this migration was written for; otherwise stop.
CREATE TEMP TABLE reader_rewrite (path TEXT PRIMARY KEY, old_readers TEXT[] NOT NULL, new_readers TEXT[] NOT NULL) ON COMMIT DROP;
INSERT INTO reader_rewrite VALUES
    ('finance/payroll-totals-2026.md',  ARRAY['dana','maya'],               ARRAY['group:finance-leadership','group:ceo']),
    ('leadership/ma-pipeline.md',       ARRAY['dana','hana','maya'],        ARRAY['group:finance-leadership','group:legal-leadership','group:ceo']),
    ('finance/audit-findings-2025.md',  ARRAY['dana','group:legal','maya'], ARRAY['group:finance-leadership','group:legal','group:ceo']),
    ('hr/review-calibration-2026.md',   ARRAY['group:hr','maya'],           ARRAY['group:hr','group:ceo']);
DO $$
DECLARE bad text;
BEGIN
    SELECT string_agg(d.path, ', ') INTO bad FROM documents d JOIN reader_rewrite w ON w.path = d.path
     WHERE (SELECT array_agg(x ORDER BY x) FROM unnest(d.readers) x) IS DISTINCT FROM w.old_readers
       AND (SELECT array_agg(x ORDER BY x) FROM unnest(d.readers) x) IS DISTINCT FROM
           (SELECT array_agg(x ORDER BY x) FROM unnest(w.new_readers) x);
    IF bad IS NOT NULL THEN
        RAISE EXCEPTION 'cannot migrate: readers of % are not what this migration expects', bad;
    END IF;
END
$$;
UPDATE chunks c SET readers = w.new_readers FROM documents d, reader_rewrite w
 WHERE d.id = c.document_id AND w.path = d.path;
UPDATE documents d SET readers = w.new_readers FROM reader_rewrite w WHERE w.path = d.path;

-- From now on a document or chunk reader is `public` or `group:<name>`: never empty, never NULL, never a
-- person. (A CHECK cannot hold a subquery, hence the immutable function.) The firewall's own values may
-- still name a person (one's own question, an HR record): that is personal data, not a document rule.
CREATE FUNCTION readers_are_groups(r TEXT[]) RETURNS boolean LANGUAGE sql IMMUTABLE AS $$
    SELECT r IS NOT NULL AND cardinality(r) > 0 AND NOT EXISTS (
        SELECT 1 FROM unnest(r) AS e WHERE e IS NULL OR NOT (e = 'public' OR e ~ '^group:[^[:space:]]+$'))
$$;
ALTER TABLE documents ADD CONSTRAINT documents_readers_groups CHECK (readers_are_groups(readers));
ALTER TABLE chunks    ADD CONSTRAINT chunks_readers_groups    CHECK (readers_are_groups(readers));

-- migrate:down
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';
ALTER TABLE documents DROP CONSTRAINT documents_readers_groups;
ALTER TABLE chunks    DROP CONSTRAINT chunks_readers_groups;
DROP FUNCTION readers_are_groups(TEXT[]);
-- Restore a document's old readers only if it still has the readers this migration set (otherwise someone
-- changed them since and the old names would be a guess); only the three rules and groups created here go.
DO $$
DECLARE bad text; other text;
BEGIN
    SELECT string_agg(path, ', ') INTO bad FROM (
        SELECT d.path FROM documents d JOIN (VALUES
            ('finance/payroll-totals-2026.md',  ARRAY['group:ceo','group:finance-leadership']),
            ('leadership/ma-pipeline.md',       ARRAY['group:ceo','group:finance-leadership','group:legal-leadership']),
            ('finance/audit-findings-2025.md',  ARRAY['group:ceo','group:finance-leadership','group:legal']),
            ('hr/review-calibration-2026.md',   ARRAY['group:ceo','group:hr'])) AS w(path, readers) ON w.path = d.path
         WHERE (SELECT array_agg(x ORDER BY x) FROM unnest(d.readers) x) IS DISTINCT FROM w.readers
        UNION
        SELECT d.path FROM chunks c JOIN documents d ON d.id = c.document_id JOIN (VALUES
            ('finance/payroll-totals-2026.md',  ARRAY['group:ceo','group:finance-leadership']),
            ('leadership/ma-pipeline.md',       ARRAY['group:ceo','group:finance-leadership','group:legal-leadership']),
            ('finance/audit-findings-2025.md',  ARRAY['group:ceo','group:finance-leadership','group:legal']),
            ('hr/review-calibration-2026.md',   ARRAY['group:ceo','group:hr'])) AS w(path, readers) ON w.path = d.path
         WHERE (SELECT array_agg(x ORDER BY x) FROM unnest(c.readers) x) IS DISTINCT FROM w.readers) x;
    IF bad IS NOT NULL THEN
        RAISE EXCEPTION 'cannot roll back: readers of % were changed after the migration. Restore them by hand, then run again.', bad;
    END IF;
    SELECT string_agg(r.group_id, ', ') INTO other FROM group_rules r
     WHERE r.group_id NOT IN ('group:finance-leadership', 'group:legal-leadership');
    IF other IS NOT NULL THEN
        RAISE EXCEPTION 'cannot roll back: other rule-based groups exist (%). Delete those rules first.', other;
    END IF;
    SELECT string_agg(DISTINCT x.id, ', ') INTO other FROM (
        SELECT d.id FROM documents d WHERE d.readers && ARRAY['group:finance-leadership','group:legal-leadership','group:ceo']
          AND d.path NOT IN ('finance/payroll-totals-2026.md','leadership/ma-pipeline.md','finance/audit-findings-2025.md','hr/review-calibration-2026.md')
        UNION SELECT c.id FROM chunks c JOIN documents d ON d.id = c.document_id
         WHERE c.readers && ARRAY['group:finance-leadership','group:legal-leadership','group:ceo']
          AND d.path NOT IN ('finance/payroll-totals-2026.md','leadership/ma-pipeline.md','finance/audit-findings-2025.md','hr/review-calibration-2026.md')) x;
    IF other IS NOT NULL THEN
        RAISE EXCEPTION 'cannot roll back: other documents name the groups created here: %', other;
    END IF;
END
$$;
UPDATE chunks c SET readers = w.old_readers FROM documents d,
    (VALUES ('finance/payroll-totals-2026.md',  ARRAY['dana','maya']),
            ('leadership/ma-pipeline.md',       ARRAY['maya','dana','hana']),
            ('finance/audit-findings-2025.md',  ARRAY['dana','maya','group:legal']),
            ('hr/review-calibration-2026.md',   ARRAY['group:hr','maya'])) AS w(path, old_readers)
 WHERE d.id = c.document_id AND w.path = d.path;
UPDATE documents d SET readers = w.old_readers FROM
    (VALUES ('finance/payroll-totals-2026.md',  ARRAY['dana','maya']),
            ('leadership/ma-pipeline.md',       ARRAY['maya','dana','hana']),
            ('finance/audit-findings-2025.md',  ARRAY['dana','maya','group:legal']),
            ('hr/review-calibration-2026.md',   ARRAY['group:hr','maya'])) AS w(path, old_readers)
 WHERE w.path = d.path;
-- rules first: deleting a rule removes the automatic memberships of its group
DELETE FROM group_rules WHERE group_id IN ('group:finance-leadership', 'group:legal-leadership');
DELETE FROM group_members WHERE group_id = 'group:ceo';
DELETE FROM principals WHERE id IN ('group:finance-leadership', 'group:legal-leadership', 'group:ceo');
DROP TRIGGER principals_group_rules_after ON principals;
DROP TRIGGER principals_group_rules_guard ON principals;
DROP TRIGGER principals_a_lock ON principals;
DROP FUNCTION principals_group_rules_after();
DROP FUNCTION principals_group_rules_guard();
DROP TRIGGER group_members_rules_del ON group_members;
DROP TRIGGER group_members_rules_upd ON group_members;
DROP TRIGGER group_members_rules_ins ON group_members;
DROP TRIGGER group_members_a_lock ON group_members;
DROP TABLE group_rules;
DROP FUNCTION group_members_after_delete();
DROP FUNCTION group_members_after_update();
DROP FUNCTION group_members_after_insert();
DROP FUNCTION group_rules_validate();
DROP FUNCTION group_rules_after();
DROP FUNCTION group_rules_no_truncate();
DROP FUNCTION group_rules_sync_groups(TEXT[]);
DROP FUNCTION group_rules_sync_people(TEXT[]);
DROP FUNCTION group_rules_qualifies(TEXT, TEXT[]);
DROP FUNCTION group_rules_lock();
