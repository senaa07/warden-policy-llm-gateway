-- migrate:up
-- Anchors are evidence: like policy_decisions they can be inserted but never changed, deleted or
-- truncated (an anchor deleted by an attacker would be re-created from tampered rows). A superuser
-- can still disable the trigger; the anchors also live in the same database until exported.
CREATE TRIGGER audit_anchors_no_truncate
    BEFORE TRUNCATE ON audit_anchors
    FOR EACH STATEMENT EXECUTE FUNCTION forbid_mutation();

CREATE TRIGGER audit_anchors_append_only
    BEFORE UPDATE OR DELETE ON audit_anchors
    FOR EACH ROW EXECUTE FUNCTION forbid_mutation();

-- migrate:down
DROP TRIGGER IF EXISTS audit_anchors_append_only ON audit_anchors;
DROP TRIGGER IF EXISTS audit_anchors_no_truncate ON audit_anchors;
