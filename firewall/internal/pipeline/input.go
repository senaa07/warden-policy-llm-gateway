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
	"github.com/senaa07/warden/firewall/internal/values"
)

// stageS5 builds the OPA input (spec 11 example + recipients and embedded_values, design 6.2) and
// evaluates it against the bundle the run is pinned to.
func (p *Pipeline) stageS5(ctx context.Context, c *Call) *Deny {
	eng, err := p.engineFor(ctx, c.Run.BundleSHA)
	if err != nil {
		return deny(CodeBundleUnavailable, err)
	}
	c.Engine = eng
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
	c.Input = map[string]any{
		"run":        map[string]any{"id": c.Req.RunID, "user": c.Run.User, "agent": c.Run.Agent, "step": c.Req.Step},
		"capability": map[string]any{"tools": nonNil(c.Claims.Tools), "constraints": constraints},
		"tool": map[string]any{"name": c.Req.Tool, "risk": c.Pin.Risk, "annotated": p.Annotated(c.Req.Tool),
			"sinks": sinks},
		"args":       args,
		"recipients": rec,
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

// digestAndRedact returns sha256(JCS(input)) and a copy of the input with value contents removed:
// the "literal" of every referenced value is dropped, and so is the text of a planner literal
// the classifier labelled above public or tagged (its label, source and reason stay; a public
// literal's text stays for replay); embedded_values already carry ids and labels only.
func digestAndRedact(in map[string]any) ([]byte, json.RawMessage, error) {
	full, err := canon.JCS(in)
	if err != nil {
		return nil, nil, err
	}
	b, err := json.Marshal(in)
	if err != nil {
		return nil, nil, err
	}
	var cp map[string]any
	if err := json.Unmarshal(b, &cp); err != nil {
		return nil, nil, err
	}
	args, _ := cp["args"].(map[string]any)
	keys := make([]string, 0, len(args))
	for k := range args {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		if a, ok := args[k].(map[string]any); ok {
			if _, isRef := a["value_id"]; isRef {
				delete(a, "literal")
			}
			if lit, _ := a["planner_literal"].(bool); lit && literalSensitiveJSON(a["label"]) {
				delete(a, "literal")
				a["literal_withheld"] = true
			}
		}
	}
	// Recipients derived from referenced values are content too: keep how many are uncovered,
	// not who they are (domains stay: the to_domains rule needs them to be replayed).
	if rec, ok := cp["recipients"].(map[string]any); ok {
		if u, ok := rec["uncovered"].([]any); ok {
			for i := range u {
				u[i] = "[redacted]"
			}
		}
	}
	red, err := canon.JCS(cp)
	if err != nil {
		return nil, nil, err
	}
	return canon.SHA256(full), red, nil
}

// paramOf extracts the "parameter x" suffix errUnparseable errors carry (for the audit reason).
func paramOf(err error) string {
	_, p, ok := strings.Cut(err.Error(), "parameter ")
	if !ok {
		return "unknown"
	}
	return p
}

// literalSensitiveJSON reports whether a serialized label is above public or tagged; a label that
// cannot be read counts as sensitive.
func literalSensitiveJSON(v any) bool {
	l, ok := v.(map[string]any)
	if !ok {
		return true
	}
	if conf, _ := l["confidentiality"].(string); conf != values.ConfPublic {
		return true
	}
	tags, ok := l["tags"].([]any)
	return !ok || len(tags) > 0
}
