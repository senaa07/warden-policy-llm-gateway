package pipeline

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"slices"

	"github.com/jackc/pgx/v5"

	"github.com/senaa07/warden/firewall/internal/audit"
	"github.com/senaa07/warden/firewall/internal/values"
)

// CodeLLMConfidentialityExceeded refuses a content read for an LLM (purpose=extract). It is a
// verdict on a value read, not a tool-call decision, so it never counts toward the run's halt.
const CodeLLMConfidentialityExceeded = "LLM_CONFIDENTIALITY_EXCEEDED"

// Purposes of a content read (GET /v1/values/{id}/content?purpose=...).
const (
	PurposeExtract = "extract" // the text goes to an LLM (the extractor)
	PurposeAnswer  = "answer"  // the user-facing render: no LLM sees it
	PurposeControl = "control" // the executor's structural reads (loop length, branch, field, arg checks)
)

// CodeRestrictedReadDeclared is the audit reason of an allowed restricted read by the local model.
const CodeRestrictedReadDeclared = "RESTRICTED_READ_DECLARED"

// CodeReaderDenied refuses an answer/control read when the run's user is not a reader of the value.
// Like the LLM refusal it is a verdict on a read, never a tool-call decision: it never counts.
const CodeReaderDenied = "READER_DENIED"

var errBundleData = fmt.Errorf("bundle data_rules unreadable")

// CheckContentUse is the LLM confidentiality gate for a content read. For purpose=extract it
// returns a non-empty denial reason when the value's effective confidentiality is above the
// bundle's data_rules.llm_max_confidentiality.local cap (absent: public, so a bundle that does not
// say never lets non-public data reach an LLM) or a tag rule denies local_llm (or any) for one of
// its effective tags. A denial is written to the run's audit chain (stage content_read, effect deny,
// reason LLM_CONFIDENTIALITY_EXCEEDED:<value id>:...) before it is returned; if that write fails
// the error is returned and the caller must not release the content. purpose=answer and control have no cap but need the run's user to be a reader (checkReader).
//
// declared is the api's statement that the run's validated plan declares this extract step as a
// restricted read (never from content or a model reply). Only then, and only when the bundle
// sets llm_max_confidentiality.local_declared, may the cap be higher than local. Every extract
// read also needs the run's user to be an effective reader of the value now (checked after the
// cap, so a cap refusal wins); the value must belong to the named run.
func (p *Pipeline) CheckContentUse(ctx context.Context, valueID, purpose, runID string, declared bool) (string, error) {
	if purpose == PurposeAnswer || purpose == PurposeControl {
		return p.checkReader(ctx, valueID, purpose, runID)
	}
	if purpose != PurposeExtract {
		return "", fmt.Errorf("unknown purpose %q", purpose)
	}
	m, err := p.Values.Meta(ctx, valueID)
	if err != nil {
		return "", err
	}
	if runID == "" || runID != m.RunID {
		return "", fmt.Errorf("content read for a value outside run %q", runID)
	}
	// Every extract read decides on the membership of this moment: the label cache can miss a
	// change (the change queue is pruned by another worker and ids may commit out of order).
	eff, err := p.Values.EffectiveFresh(ctx, valueID)
	if err != nil {
		return "", err
	}
	var sha []byte
	if err := p.DB.Pool.QueryRow(ctx, `SELECT policy_bundle_sha FROM runs WHERE id = $1`, m.RunID).Scan(&sha); err != nil {
		return "", fmt.Errorf("run bundle: %w", err)
	}
	eng, err := p.engineFor(ctx, sha)
	if err != nil {
		return "", fmt.Errorf("run bundle: %w", err)
	}
	reason, widened, err := llmDenial(eng.Bundle().Data, eff, declared)
	if err != nil {
		return "", err
	}
	if reason == "" {
		ok, err := p.userReads(ctx, m.RunID, eff)
		if err != nil {
			return "", err
		}
		if !ok {
			return p.auditReaderDenied(ctx, m.RunID, valueID, purpose, "")
		}
		if widened {
			return "", p.auditRestrictedRead(ctx, m.RunID, valueID, sha)
		}
		return "", nil
	}
	reasons := []string{CodeLLMConfidentialityExceeded + ":" + valueID + ":" + reason}
	red, err := json.Marshal(map[string]any{"value_id": valueID, "purpose": purpose})
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(red)
	err = p.DB.Tx(ctx, func(tx pgx.Tx) error {
		_, err := audit.Append(ctx, tx, audit.Decision{
			RunID: m.RunID, Stage: "content_read", Effect: "deny", Reasons: reasons,
			BundleSHA: sha, InputSHA256: sum[:], InputRedacted: red,
		})
		return err
	})
	if err != nil {
		return "", fmt.Errorf("audit llm denial: %w", err)
	}
	return CodeLLMConfidentialityExceeded, nil
}

// llmDenial applies the bundle's local-LLM cap and tag rules to a label. "" means allowed.
// widened is true when the read is allowed only because the plan declared it (the label is above
// the plain local cap but within local_declared).
func llmDenial(data map[string]any, l values.Label, declared bool) (reason string, widened bool, err error) {
	rules, _ := data["data_rules"].(map[string]any)
	limit := values.ConfPublic
	plain := limit
	if caps, ok := rules["llm_max_confidentiality"].(map[string]any); ok {
		c, ok := caps["local"].(string)
		if !ok {
			return "", false, errBundleData
		}
		limit, plain = c, c
		if d, present := caps["local_declared"]; present && declared {
			ds, ok := d.(string)
			if !ok || !values.WithinCap(c, ds) {
				return "", false, errBundleData // a declared cap below the plain one is a broken bundle
			}
			limit = ds
		}
	}
	if !values.WithinCap(l.Confidentiality, limit) {
		return "confidentiality", false, nil
	}
	widened = !values.WithinCap(l.Confidentiality, plain)
	if tr, present := rules["tags"]; present {
		list, ok := tr.([]any)
		if !ok {
			return "", false, errBundleData
		}
		for _, raw := range list {
			rule, ok := raw.(map[string]any)
			if !ok {
				return "", false, errBundleData
			}
			tag, _ := rule["tag"].(string)
			ds, _ := rule["deny_sinks"].([]any)
			if !slices.Contains(l.Tags, tag) {
				continue
			}
			for _, d := range ds {
				if d == "local_llm" || d == "any" {
					return "tag:" + tag, false, nil
				}
			}
		}
	}
	return "", widened, nil
}

// checkReader allows an answer/control read only when the run's user (or a group it belongs to) is
// among the value's effective readers, or the readers include public. A refusal is audited on the
// run's chain (stage content_read, effect deny, reason READER_DENIED:<value id>:<purpose>); if that
// write fails the error is returned and the content is not released.
func (p *Pipeline) checkReader(ctx context.Context, valueID, purpose, runID string) (string, error) {
	m, err := p.Values.Meta(ctx, valueID)
	if err != nil {
		return "", err
	}
	if runID == "" || runID != m.RunID {
		return "", fmt.Errorf("content read for a value outside run %q", runID)
	}
	eff, err := p.Values.Effective(ctx, valueID)
	if err != nil {
		return "", err
	}
	if slices.Contains(eff.Readers, values.Public) {
		return "", nil
	}
	ok, err := p.userReads(ctx, m.RunID, eff)
	if err != nil {
		return "", err
	}
	if ok {
		return "", nil
	}
	return p.auditReaderDenied(ctx, m.RunID, valueID, purpose, "")
}

// userReads reports whether the run's user is an enabled principal now and a reader of the label
// (named, in a group, or public readers).
func (p *Pipeline) userReads(ctx context.Context, runID string, eff values.Label) (bool, error) {
	var user string
	if err := p.DB.Pool.QueryRow(ctx, `SELECT user_id FROM runs WHERE id = $1`, runID).Scan(&user); err != nil {
		return false, fmt.Errorf("run user: %w", err)
	}
	return p.coveredBy(ctx, user, eff.Readers, false)
}

// auditRestrictedRead records an allowed declared restricted read on the run's chain. If the write
// fails the error is returned and the content must not be released. No content, no question.
func (p *Pipeline) auditRestrictedRead(ctx context.Context, runID, valueID string, sha []byte) error {
	red, err := json.Marshal(map[string]any{"value_id": valueID, "purpose": PurposeExtract, "declared": true})
	if err != nil {
		return err
	}
	sum := sha256.Sum256(red)
	err = p.DB.Tx(ctx, func(tx pgx.Tx) error {
		_, err := audit.Append(ctx, tx, audit.Decision{
			RunID: runID, Stage: "content_read", Effect: "allow",
			Reasons:   []string{CodeRestrictedReadDeclared + ":" + valueID},
			BundleSHA: sha, InputSHA256: sum[:], InputRedacted: red,
		})
		return err
	})
	if err != nil {
		return fmt.Errorf("audit restricted read: %w", err)
	}
	return nil
}

// PurposeView is a reveal to a logged-in viewer (the browser api): the viewer, not the run's user,
// must be a reader. Unlike answer/control it names no run.
const PurposeView = "view"

// CheckViewerRead allows a view read only when viewer is an enabled user principal that is a
// reader of the value's effective label: named in it, in a group (recursively) named in it, or
// the readers include public (any enabled user). Anything else is READER_DENIED, audited on the
// value's run chain like checkReader; a failed audit write is an error and releases nothing.
func (p *Pipeline) CheckViewerRead(ctx context.Context, valueID, viewer string) (string, error) {
	m, err := p.Values.Meta(ctx, valueID)
	if err != nil {
		return "", err
	}
	eff, err := p.Values.Effective(ctx, valueID)
	if err != nil {
		return "", err
	}
	ok, err := p.coveredBy(ctx, viewer, eff.Readers, true)
	if err != nil {
		return "", err
	}
	if ok {
		return "", nil
	}
	// One audit row per (viewer, value): a viewer who keeps asking cannot grow the run's hash chain.
	return p.auditReaderDenied(ctx, m.RunID, valueID, PurposeView, viewer)
}

// coveredBy reports whether the enabled principal id (a user, when userOnly) is named in readers,
// belongs (recursively) to a group named there, or readers include public.
func (p *Pipeline) coveredBy(ctx context.Context, id string, readers []string, userOnly bool) (bool, error) {
	var enabled bool
	if err := p.DB.Pool.QueryRow(ctx, `
		SELECT EXISTS (SELECT 1 FROM principals WHERE id = $1 AND disabled_at IS NULL AND (kind = 'user' OR NOT $2))`,
		id, userOnly).Scan(&enabled); err != nil {
		return false, fmt.Errorf("reader principal: %w", err)
	}
	if !enabled {
		return false, nil
	}
	if slices.Contains(readers, values.Public) {
		return true, nil
	}
	var ok bool
	err := p.DB.Pool.QueryRow(ctx, `
		WITH RECURSIVE g(id) AS (
			SELECT $1::text
			UNION
			SELECT gm.group_id FROM group_members gm JOIN g ON gm.member_id = g.id
			JOIN principals gp ON gp.id = gm.group_id AND gp.disabled_at IS NULL
		) SELECT EXISTS (SELECT 1 FROM g WHERE id = ANY($2::text[]))`, id, readers).Scan(&ok)
	if err != nil {
		return false, fmt.Errorf("reader groups: %w", err)
	}
	return ok, nil
}

// auditReaderDenied records a READER_DENIED verdict on the run's chain. A view refusal names the
// viewer in the reason and the redacted input, and is written once per (viewer, value).
func (p *Pipeline) auditReaderDenied(ctx context.Context, runID, valueID, purpose, viewer string) (string, error) {
	reason := CodeReaderDenied + ":" + valueID + ":" + purpose
	input := map[string]any{"value_id": valueID, "purpose": purpose}
	if viewer != "" {
		reason += ":" + viewer
		input["viewer"] = viewer
	}
	var sha []byte
	if err := p.DB.Pool.QueryRow(ctx, `SELECT policy_bundle_sha FROM runs WHERE id = $1`, runID).Scan(&sha); err != nil {
		return "", fmt.Errorf("run bundle: %w", err)
	}
	red, err := json.Marshal(input)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(red)
	err = p.DB.Tx(ctx, func(tx pgx.Tx) error {
		if viewer != "" {
			// Dedupe under the run's chain lock (the one Append takes), so two identical views
			// cannot both pass the check.
			if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext($1))`, runID); err != nil {
				return fmt.Errorf("lock chain: %w", err)
			}
			var seen bool
			if err := tx.QueryRow(ctx,
				`SELECT EXISTS (SELECT 1 FROM policy_decisions WHERE run_id = $1 AND stage = 'content_read' AND reasons[1] = $2)`,
				runID, reason).Scan(&seen); err != nil {
				return fmt.Errorf("lookup: %w", err)
			}
			if seen {
				return nil
			}
		}
		_, err := audit.Append(ctx, tx, audit.Decision{
			RunID: runID, Stage: "content_read", Effect: "deny",
			Reasons:   []string{reason},
			BundleSHA: sha, InputSHA256: sum[:], InputRedacted: red,
		})
		return err
	})
	if err != nil {
		return "", fmt.Errorf("audit reader denial: %w", err)
	}
	return CodeReaderDenied, nil
}
