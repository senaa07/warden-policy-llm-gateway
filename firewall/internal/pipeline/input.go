package pipeline

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/senaa07/warden/firewall/internal/canon"
	"github.com/senaa07/warden/firewall/internal/policy"
)

// stageS5 builds the OPA input (spec 11 example + recipients and embedded_values, design 6.2) and
// evaluates it against the bundle the run is pinned to.
func (p *Pipeline) stageS5(ctx context.Context, c *Call) *Deny {
	eng, err := p.engineFor(ctx, c.Run.BundleSHA)
	if err != nil {
		return deny(CodeBundleUnavailable, err)
	}
	c.Engine = eng
	// Defence in depth for the eval-only labels switch: a bundle with labels off is only ever
	// decided for an evaluation agent, whatever state the agents/policy_bundles tables are in.
	if !eng.Bundle().LabelsEnabled() && !policy.IsEvalAgent(c.Run.Agent) {
		return deny(CodeBundleUnavailable, errors.New("labels are off in the run's bundle but the agent is not an evaluation agent"))
	}
	org := orgOf(eng.Bundle().Data)
	rec, err := p.analyseRecipients(ctx, c, org)
	switch {
	case errors.Is(err, errUnparseable):
		return deny(CodeRecipientUnparseable, err, CodeRecipientUnparseable+":"+paramOf(err))
	case err != nil:
		return deny(CodeLabelFailed, err)
	}
	c.Recipients = rec
	args := make(map[string]any, len(c.Args))
	for name, a := range c.Args {
		e := map[string]any{"label": labelJSON(a.Label), "literal": a.JSON, "provenance": a.Provenance, "planner_literal": a.Literal}
		if a.Literal {
			// How the label was decided: where from and why, never the text.
			e["classification"] = map[string]any{"source": a.Source, "reason": a.Reason}
		}
		if a.ValueID != "" {
			e["value_id"] = a.ValueID
		}
		if s, ok := c.sink(name); ok {
			// url sinks list the non-public values they embed (data sinks carry their own labels).
			if s.Kind == "url" {
				if _, isStr := a.JSON.(string); !isStr {
					return deny(CodeArgsInvalid, errors.New("url argument is not a string"), CodeArgsInvalid+":"+name)
				}
				ev, err := p.embeddedValues(ctx, c.Req.RunID, a.Strings)
				if err != nil {
					return deny(CodeValueUnavailable, err)
				}
				e["embedded_values"] = ev
			}
		}
		args[name] = e
	}
	sinks := make([]any, 0, len(c.Sinks))
	for _, s := range c.Sinks {
		m := map[string]any{"param": s.Param, "kind": s.Kind}
		if s.RequiresIntegrity != "" {
			m["requires_integrity"] = s.RequiresIntegrity
		}
		sinks = append(sinks, m)
	}
	constraints := c.Claims.Constraints
	if constraints == nil {
		constraints = map[string]any{}
	}
	// The run user's enabled groups come from the database at decision time, never from the
	// client. If they cannot be read the call is denied (fail closed).
	groups, err := p.runGroups(ctx, c.Run.User)
	if err != nil {
		return deny(CodePDPUnavailable, err)
	}
	c.Input = map[string]any{
		"run":        map[string]any{"id": c.Req.RunID, "user": c.Run.User, "agent": c.Run.Agent, "step": c.Req.Step, "groups": groups},
		"capability": map[string]any{"tools": nonNil(c.Claims.Tools), "constraints": constraints},
		"tool": map[string]any{"name": c.Req.Tool, "risk": c.Pin.Risk, "annotated": p.Annotated(c.Req.Tool),
			"sinks": sinks},
		"args":       args,
		"recipients": rec,
	}
	if d := p.addFunds(ctx, c, eng.Bundle().Data); d != nil {
		return d
	}
	// The input must be exactly what OPA sees: normalize through JSON so numbers and nested
	// types are the ones OPA decodes (and the digest covers them).
	norm, err := normalize(c.Input)
	if err != nil {
		return deny(CodePDPUnavailable, err)
	}
	c.Input = norm
	d, err := eng.Decide(ctx, c.Input)
	if err != nil {
		return deny(CodePDPUnavailable, err)
	}
	c.Decision = d
	return nil
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func normalize(in map[string]any) (map[string]any, error) {
	b, err := json.Marshal(in)
	if err != nil {
		return nil, fmt.Errorf("input marshal: %w", err)
	}
	var out map[string]any
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	if err := dec.Decode(&out); err != nil {
		return nil, fmt.Errorf("input decode: %w", err)
	}
	return out, nil
}

// literalFP fingerprints a planner literal's JSON value (keyed and salted by the run, see
// values.Store.Fingerprint).
type literalFP func(v any) (string, error)

// digestAndRedact returns the input digest and a copy of the input with value contents removed.
// No planner literal text is ever recorded, not even a public one: the audit row keeps the
// literal's label and classification (source, generated reason) and `literal_fp`, a keyed
// fingerprint, and the digest is taken over the same input with each literal replaced by that
// fingerprint, so a reader of the table cannot confirm a guessed literal offline. The text lives
// only sealed in tool_calls.args_refs (retention applies), from which the decided input is
// rebuilt for replay. The "literal" of every referenced value is dropped too, and uncovered
// recipients are redacted; embedded_values already carry ids and labels only.
func digestAndRedact(in map[string]any, fp literalFP) ([]byte, json.RawMessage, error) {
	b, err := json.Marshal(in)
	if err != nil {
		return nil, nil, err
	}
	var full map[string]any
	if err := json.Unmarshal(b, &full); err != nil {
		return nil, nil, err
	}
	args, _ := full["args"].(map[string]any)
	keys := make([]string, 0, len(args))
	for k := range args {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	fps := map[string]string{}
	for _, k := range keys {
		a, ok := args[k].(map[string]any)
		if !ok {
			continue
		}
		if lit, _ := a["planner_literal"].(bool); lit {
			f, err := fp(a["literal"])
			if err != nil {
				return nil, nil, fmt.Errorf("literal fingerprint: %w", err)
			}
			fps[k] = f
			a["literal"] = map[string]any{"fp": f}
		}
	}
	jcs, err := canon.JCS(full)
	if err != nil {
		return nil, nil, err
	}
	for _, k := range keys {
		a, ok := args[k].(map[string]any)
		if !ok {
			continue
		}
		if _, isRef := a["value_id"]; isRef {
			delete(a, "literal")
		}
		if f, isLit := fps[k]; isLit {
			delete(a, "literal")
			a["literal_fp"], a["literal_withheld"] = f, true
		}
	}
	// Recipients derived from referenced values are content too: keep how many are uncovered,
	// not who they are (domains stay: the to_domains rule needs them to be replayed).
	if rec, ok := full["recipients"].(map[string]any); ok {
		for _, k := range []string{"uncovered", "not_in_request"} {
			if u, ok := rec[k].([]any); ok {
				for i := range u {
					u[i] = "[redacted]"
				}
			}
		}
	}
	red, err := canon.JCS(full)
	if err != nil {
		return nil, nil, err
	}
	return canon.SHA256(jcs), red, nil
}

// paramOf extracts the "parameter x" suffix errUnparseable errors carry (for the audit reason).
func paramOf(err error) string {
	_, p, ok := strings.Cut(err.Error(), "parameter ")
	if !ok {
		return "unknown"
	}
	return p
}

// runGroups is the sorted list of the user's enabled groups (one level, like principalsOf in
// rag_result.go): empty when the user is missing or disabled; disabled groups do not count. It never
// includes the user id or "public".
func (p *Pipeline) runGroups(ctx context.Context, user string) ([]string, error) {
	rows, err := p.DB.Pool.Query(ctx, `SELECT m.group_id FROM group_members m
		JOIN principals g ON g.id = m.group_id AND g.disabled_at IS NULL
		JOIN principals u ON u.id = m.member_id AND u.disabled_at IS NULL
		WHERE m.member_id = $1 ORDER BY m.group_id`, user)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var g string
		if err := rows.Scan(&g); err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// addFunds puts input.funds.sufficient into the input of a tool the bundle lists under `payments`:
// whether the company account holds the amount. The balance is read at every decision, compared by
// the database, and never enters the input or the audit row. An amount that is not a positive number
// adds nothing (the policy denies it as invalid). A failed read refuses the call.
func (p *Pipeline) addFunds(ctx context.Context, c *Call, bundle map[string]any) *Deny {
	payments, _ := bundle["payments"].([]any)
	a, ok := c.Args["amount"]
	if !ok || !slices.Contains(payments, any(c.Req.Tool)) {
		return nil
	}
	if f, isNum := a.JSON.(float64); !isNum || f <= 0 {
		return nil
	}
	amount, err := json.Marshal(a.JSON)
	if err != nil {
		return deny(CodeBalanceUnavailable, err)
	}
	var sufficient bool
	if err := p.DB.Pool.QueryRow(ctx, `SELECT balance >= $1::text::numeric FROM bank_accounts WHERE id = 'company'`, string(amount)).Scan(&sufficient); err != nil {
		return deny(CodeBalanceUnavailable, fmt.Errorf("company balance: %w", err))
	}
	c.Input["funds"] = map[string]any{"sufficient": sufficient}
	return nil
}
