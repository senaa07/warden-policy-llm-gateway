package pipeline

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/senaa07/warden/firewall/internal/approvals"
	"github.com/senaa07/warden/firewall/internal/values"
)

const previewRunes = 200

// stageApproval (S8, run between S4 and S5) validates the approval_id of a resubmission and
// endorses the untrusted referenced arguments of this one call. The approval binds to the exact
// call (run, tool, argument digest, pinned bundle); anything else is refused. A call without an
// approval_id passes through.
func (p *Pipeline) stageApproval(ctx context.Context, c *Call) *Deny {
	if c.Req.ApprovalID == "" {
		return nil
	}
	refs, err := argsRefs(c.Req.Args)
	if err != nil {
		return deny(CodeApprovalUnavail, err)
	}
	digest, err := p.approvalDigest(c.Req.RunID, refs)
	if err != nil {
		return deny(CodeApprovalUnavail, err)
	}
	g, err := approvals.Check(ctx, p.DB.Pool, c.Req.ApprovalID, c.Req.RunID, c.Req.Tool, digest, c.Run.BundleSHA, time.Now())
	switch {
	case errors.Is(err, approvals.ErrRejected):
		return deny(CodeApprovalRejected, err)
	case errors.Is(err, approvals.ErrTimeout):
		return deny(CodeApprovalTimeout, err)
	case errors.Is(err, approvals.ErrPending):
		// Not decided yet: answer pending_approval for the same approval. No new row, no denial.
		d := deny(CodeApprovalPending, err)
		d.PendingApproval, d.PendingToolCall = g.ID, g.ToolCallID
		return d
	case errors.Is(err, approvals.ErrMismatch):
		return deny(CodeApprovalMismatch, err)
	case err != nil:
		return deny(CodeApprovalUnavail, err)
	}
	c.Approval = g
	// Endorsement is per call: only this call's S5 input sees the untrusted arguments as
	// endorsed. The stored values are never changed (values.Effective is always unendorsed).
	for _, a := range c.Args {
		if !a.Literal && a.Label.Integrity != values.Trusted {
			a.Label.Endorsed = true
		}
	}
	return nil
}

// literalPreviewAllowed says whether a planner literal's text may be stored in the approval row: only
// when the classifier labelled it public and untagged. Anything else is kept sealed in the call's
// args_refs and shown to an approver at read time, if the approver is a reader of the literal's
// label (task 8b).
func literalPreviewAllowed(a *argInfo) bool { return !a.sensitiveLiteral() }

// provenanceFor builds shown_provenance: for every argument the value id, effective label,
// producer (`<tool>#<call_id>` / user_query / planner_literal) and a typed placeholder. Content
// is stored only when it may be (a public value, or a public planner literal via the hook above); a
// value or literal above public is never copied into this row. The approvals service reveals such content
// at read time, and only to an approver who is a reader of the value's label.
func (c *Call) provenanceFor(reasons []string) ([]byte, error) {
	args := make(map[string]any, len(c.Args))
	for name, a := range c.Args {
		e := map[string]any{
			"label":    labelJSON(a.Label),
			"producer": producerOf(a),
			"literal":  a.Literal,
			"type":     typeOf(a.JSON),
		}
		if a.ValueID != "" {
			e["value_id"] = a.ValueID
		}
		showable := a.Label.Confidentiality == values.ConfPublic
		if a.Literal {
			e["classification"] = map[string]any{"source": a.Source, "reason": a.Reason}
			showable = literalPreviewAllowed(a)
			if !showable {
				// the sealed text lives in tool_calls.args_refs; the service reveals it per viewer
				e["literal_sealed"] = true
			}
		}
		if showable {
			prev, err := preview(a.JSON)
			if err != nil {
				return nil, err
			}
			e["preview"] = prev
		} else {
			e["preview_withheld"] = approvals.WithheldNonPublic
		}
		args[name] = e
	}
	return json.Marshal(map[string]any{
		"tool": c.Req.Tool, "run_user": c.Run.User, "reasons": reasons, "args": args,
	})
}

func typeOf(v any) string {
	switch v.(type) {
	case string:
		return "string"
	case float64, json.Number:
		return "number"
	case bool:
		return "boolean"
	case []any:
		return "array"
	case map[string]any:
		return "object"
	}
	return "unknown"
}

func producerOf(a *argInfo) string {
	if a.Literal || len(a.Provenance) == 0 {
		return "planner_literal"
	}
	kind, ref, _ := strings.Cut(a.Provenance[0], ":")
	if kind == "tool_output" && ref != "" {
		return ref
	}
	return kind
}

func preview(v any) (string, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return "", fmt.Errorf("preview: %w", err)
	}
	s := string(b)
	if str, ok := v.(string); ok {
		s = str
	}
	if utf8.RuneCountInString(s) > previewRunes {
		r := []rune(s)
		s = string(r[:previewRunes]) + "..."
	}
	return s, nil
}

// FourEyes reports whether the bundle with this sha lists tool under approval.four_eyes. A bundle
// that cannot be loaded is an error (callers fail closed).
func (p *Pipeline) FourEyes(ctx context.Context, bundleSHA []byte, tool string) (bool, error) {
	eng, err := p.engineFor(ctx, bundleSHA)
	if err != nil {
		return false, err
	}
	approval, _ := eng.Bundle().Data["approval"].(map[string]any)
	list, _ := approval["four_eyes"].([]any)
	for _, t := range list {
		if s, ok := t.(string); ok && s == tool {
			return true, nil
		}
	}
	return false, nil
}
