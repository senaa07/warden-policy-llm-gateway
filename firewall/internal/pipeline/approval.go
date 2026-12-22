package pipeline

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/senaa07/warden/firewall/internal/approvals"
	"github.com/senaa07/warden/firewall/internal/values"
)

const previewRunes = 200

// stageApproval (S8, run between S4 and S5) validates the approval_id of a resubmission and, for an
// approver's approval only, endorses the untrusted referenced arguments of this one call. A user's
// confirmation never endorses anything. The approval binds to the exact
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
	confirmation := g != nil && g.Kind == approvals.KindUserConfirm
	switch {
	case errors.Is(err, approvals.ErrRejected):
		if confirmation {
			return deny(CodeConfirmDeclined, err)
		}
		return deny(CodeApprovalRejected, err)
	case errors.Is(err, approvals.ErrTimeout):
		if confirmation {
			return deny(CodeConfirmTimeout, err)
		}
		return deny(CodeApprovalTimeout, err)
	case errors.Is(err, approvals.ErrPending):
		// Not decided yet: answer pending_approval for the same approval. No new row, no denial.
		d := deny(CodeApprovalPending, err)
		d.PendingApproval, d.PendingToolCall, d.PendingKind = g.ID, g.ToolCallID, g.Kind
		return d
	case errors.Is(err, approvals.ErrMismatch):
		return deny(CodeApprovalMismatch, err)
	case err != nil:
		return deny(CodeApprovalUnavail, err)
	}
	c.Approval = g
	if g.Kind != approvals.KindApprover {
		return nil
	}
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
func (c *Call) provenanceFor(reasons []string, confirmationID string) ([]byte, error) {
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
	out := map[string]any{"tool": c.Req.Tool, "run_user": c.Run.User, "reasons": reasons, "args": args}
	if confirmationID != "" {
		out["confirmation_id"] = confirmationID // checked when the approver's approval is used
	}
	return json.Marshal(out)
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

// CallArgs returns the exact arguments of a stored tool call, for the confirmation its run's user
// reads: planner literals (opened when sealed) and referenced values as the tool receives them.
func (p *Pipeline) CallArgs(ctx context.Context, toolCallID string) (map[string]approvals.CallArg, error) {
	var refs []byte
	if err := p.DB.Pool.QueryRow(ctx, `SELECT args_refs FROM tool_calls WHERE id = $1`, toolCallID).Scan(&refs); err != nil {
		return nil, fmt.Errorf("tool call args: %w", err)
	}
	var m map[string]struct {
		Ref     string          `json:"ref"`
		Literal json.RawMessage `json:"literal"`
		Sealed  string          `json:"literal_sealed"`
	}
	if err := json.Unmarshal(refs, &m); err != nil {
		return nil, fmt.Errorf("args_refs: %w", err)
	}
	out := make(map[string]approvals.CallArg, len(m))
	for name, e := range m {
		var a approvals.CallArg
		switch {
		case e.Ref != "":
			meta, err := p.Values.Meta(ctx, e.Ref)
			if err != nil {
				return nil, err
			}
			content, err := p.Values.Content(ctx, e.Ref)
			if err != nil {
				return nil, err
			}
			label, err := p.Values.Effective(ctx, e.Ref)
			if err != nil {
				return nil, err
			}
			if a.Value, err = jsonOf(meta.ValueType, content); err != nil {
				return nil, err
			}
			a.Referenced, a.Readers = true, label.Readers
		case e.Sealed != "":
			blob, err := base64.StdEncoding.DecodeString(e.Sealed)
			if err != nil {
				return nil, fmt.Errorf("sealed literal: %w", err)
			}
			raw, err := p.Values.OpenText(toolCallID+"/"+name, blob)
			if err != nil {
				return nil, err
			}
			a.Value = json.RawMessage(raw)
		case e.Literal != nil:
			a.Value = e.Literal
		default:
			return nil, fmt.Errorf("argument %q cannot be read", name)
		}
		out[name] = a
	}
	return out, nil
}

// FourEyes reports whether the run's user may not decide an approver approval of tool: the bundle
// with this sha lists it under approval.four_eyes, or under approval.confirm (the requester already
// confirmed; the second pair of eyes must be someone else's). A bundle
// that cannot be loaded is an error (callers fail closed).
func (p *Pipeline) FourEyes(ctx context.Context, bundleSHA []byte, tool string) (bool, error) {
	eng, err := p.engineFor(ctx, bundleSHA)
	if err != nil {
		return false, err
	}
	approval, _ := eng.Bundle().Data["approval"].(map[string]any)
	for _, key := range []string{"four_eyes", "confirm"} {
		if list, _ := approval[key].([]any); slices.Contains(list, any(tool)) {
			return true, nil
		}
	}
	return false, nil
}
