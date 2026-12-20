-- migrate:up
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- Fix round 1 for 20261222000004 (that migration is applied on development databases; it is not rolled
-- back, so these changes are a new migration).

-- 1. Deleting, renaming or retyping a principal takes the same advisory lock as the recomputation, before
--    the statement locks a row. Without it a rule could be inserted (uncommitted) while the group it
--    requires is deleted in another transaction, and both commit.
CREATE TRIGGER principals_a_lock_del BEFORE DELETE ON principals
    FOR EACH STATEMENT EXECUTE FUNCTION group_rules_lock();
DROP TRIGGER principals_a_lock ON principals;
CREATE TRIGGER principals_a_lock BEFORE UPDATE OF disabled_at, kind, id ON principals
    FOR EACH STATEMENT EXECUTE FUNCTION group_rules_lock();

-- 2. A group a rule needs, or a rule-based group, cannot be renamed or stop being a group; a person
--    that is a member of a rule-based group or of a required group cannot become a group (that would
--    be a nested group, which the triggers refuse everywhere else).
CREATE FUNCTION principals_group_rules_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.id = OLD.id AND NEW.kind = OLD.kind THEN
        RETURN NEW;
    END IF;
    IF EXISTS (SELECT 1 FROM group_rules r WHERE r.group_id = OLD.id OR OLD.id = ANY (r.requires)) THEN
        RAISE EXCEPTION 'group % is part of a rule: it cannot be renamed or change kind', OLD.id
            USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.kind = 'group' AND OLD.kind <> 'group' AND EXISTS (
        SELECT 1 FROM group_members gm WHERE gm.member_id = OLD.id AND (
            gm.group_id IN (SELECT group_id FROM group_rules)
            OR EXISTS (SELECT 1 FROM group_rules r WHERE gm.group_id = ANY (r.requires)))) THEN
        RAISE EXCEPTION 'a member of a rule-based or required group cannot become a group'
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER principals_group_rules_change BEFORE UPDATE OF kind, id ON principals
    FOR EACH ROW EXECUTE FUNCTION principals_group_rules_change();

-- 3. `public` means everyone: it is never mixed with other readers (ingest already refuses it). A group
--    that does not exist is accepted as it is: nobody can read the document (fail closed). Replacing the
--    function applies to the existing CHECK constraints for every later write.
CREATE OR REPLACE FUNCTION readers_are_groups(r TEXT[]) RETURNS boolean LANGUAGE sql IMMUTABLE AS $$
    SELECT r IS NOT NULL AND cardinality(r) > 0 AND NOT EXISTS (
        SELECT 1 FROM unnest(r) AS e WHERE e IS NULL OR NOT (e = 'public' OR e ~ '^group:[^[:space:]]+$'))
       AND (cardinality(r) = 1 OR array_position(r, 'public') IS NULL)
$$;

-- migrate:down
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';
CREATE OR REPLACE FUNCTION readers_are_groups(r TEXT[]) RETURNS boolean LANGUAGE sql IMMUTABLE AS $$
    SELECT r IS NOT NULL AND cardinality(r) > 0 AND NOT EXISTS (
        SELECT 1 FROM unnest(r) AS e WHERE e IS NULL OR NOT (e = 'public' OR e ~ '^group:[^[:space:]]+$'))
$$;
DROP TRIGGER principals_group_rules_change ON principals;
DROP FUNCTION principals_group_rules_change();
DROP TRIGGER principals_a_lock ON principals;
DROP TRIGGER principals_a_lock_del ON principals;
CREATE TRIGGER principals_a_lock BEFORE UPDATE OF disabled_at ON principals
    FOR EACH STATEMENT EXECUTE FUNCTION group_rules_lock();
