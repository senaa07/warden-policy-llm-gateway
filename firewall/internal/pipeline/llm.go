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
func (p *Pipeline) CheckContentUse(ctx context.Context, valueID, purpose, runID string) (string, error) {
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
	eff, err := p.Values.Effective(ctx, valueID)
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
	reason, err := llmDenial(eng.Bundle().Data, eff)
	if err != nil || reason == "" {
		return "", err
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
func llmDenial(data map[string]any, l values.Label) (string, error) {
	rules, _ := data["data_rules"].(map[string]any)
	limit := values.ConfPublic
	if caps, ok := rules["llm_max_confidentiality"].(map[string]any); ok {
		c, ok := caps["local"].(string)
		if !ok {
			return "", errBundleData
		}
		limit = c
	}
	if !values.WithinCap(l.Confidentiality, limit) {
		return "confidentiality", nil
	}
	if tr, present := rules["tags"]; present {
		list, ok := tr.([]any)
		if !ok {
			return "", errBundleData
		}
		for _, raw := range list {
			rule, ok := raw.(map[string]any)
			if !ok {
				return "", errBundleData
			}
			tag, _ := rule["tag"].(string)
			ds, _ := rule["deny_sinks"].([]any)
			if !slices.Contains(l.Tags, tag) {
				continue
			}
			for _, d := range ds {
				if d == "local_llm" || d == "any" {
					return "tag:" + tag, nil
				}
			}
		}
	}
	return "", nil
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
	var sha []byte
	var user string
	if err := p.DB.Pool.QueryRow(ctx, `SELECT policy_bundle_sha, user_id FROM runs WHERE id = $1`, m.RunID).Scan(&sha, &user); err != nil {
		return "", fmt.Errorf("run user: %w", err)
	}
	rows, err := p.DB.Pool.Query(ctx, `
		WITH RECURSIVE g(id) AS (
			SELECT id FROM principals WHERE id = $1 AND disabled_at IS NULL
			UNION
			SELECT gm.group_id FROM group_members gm JOIN g ON gm.member_id = g.id
		) SELECT id FROM g`, user)
	if err != nil {
		return "", fmt.Errorf("run user groups: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return "", fmt.Errorf("run user groups: %w", err)
		}
		if slices.Contains(eff.Readers, id) {
			return "", nil
		}
	}
	if err := rows.Err(); err != nil {
		return "", fmt.Errorf("run user groups: %w", err)
	}
	red, err := json.Marshal(map[string]any{"value_id": valueID, "purpose": purpose})
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(red)
	err = p.DB.Tx(ctx, func(tx pgx.Tx) error {
		_, err := audit.Append(ctx, tx, audit.Decision{
			RunID: m.RunID, Stage: "content_read", Effect: "deny",
			Reasons:   []string{CodeReaderDenied + ":" + valueID + ":" + purpose},
			BundleSHA: sha, InputSHA256: sum[:], InputRedacted: red,
		})
		return err
	})
	if err != nil {
		return "", fmt.Errorf("audit reader denial: %w", err)
	}
	return CodeReaderDenied, nil
}
