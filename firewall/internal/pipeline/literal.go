package pipeline

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/senaa07/warden/firewall/internal/literals"
	"github.com/senaa07/warden/firewall/internal/values"
)

// literalBundle returns the classification view of the run's pinned bundle (its literal_terms),
// compiled once per bundle hash.
func (p *Pipeline) literalBundle(ctx context.Context, sha []byte) (literals.Bundle, error) {
	if v, ok := p.litBundles.Load(string(sha)); ok {
		return v.(literals.Bundle), nil
	}
	eng, err := p.engineFor(ctx, sha)
	if err != nil {
		return literals.Bundle{}, err
	}
	rules := eng.Bundle().Data["data_rules"]
	b, err := literals.NewBundle(sha, rules)
	if err != nil {
		return literals.Bundle{}, err
	}
	p.litBundles.Store(string(sha), b)
	return b, nil
}

// classifyLiteral labels one planner literal. The classifier's answer (label, source, reason) is
// kept on the argument for the audit row and the approval; the text never leaves the call.
func (p *Pipeline) classifyLiteral(ctx context.Context, c *Call, name string, a *argInfo) *Deny {
	var texts []string
	collectStrings(a.JSON, &texts)
	text := strings.Join(texts, "\n")
	if text == "" {
		// numbers, booleans and null carry no text to classify
		a.Label = values.Label{Integrity: values.Trusted, Confidentiality: values.ConfPublic, Readers: []string{values.Public}, Tags: []string{}}
		a.Classified, a.Source, a.Reason = true, string(literals.SourceRules), "no text"
		return nil
	}
	b, err := p.literalBundle(ctx, c.Run.BundleSHA)
	if err != nil {
		return deny(CodeBundleUnavailable, fmt.Errorf("literal bundle: %w", err))
	}
	var opts []literals.Option
	if s, ok := c.sink(name); ok && s.Kind == "recipient" {
		opts = append(opts, literals.Recipient())
	}
	var (
		l   values.Label
		src literals.Source
		why string
	)
	if p.Literals == nil {
		l, src, why = literals.Fallback("not_configured")
	} else if l, src, why, err = p.Literals.Classify(ctx, text, b, opts...); err != nil {
		return deny(CodeLabelFailed, errors.Join(errors.New("classify literal"), err), CodeLabelFailed+":"+name)
	}
	a.Label, a.Classified, a.Source, a.Reason = l, true, string(src), why
	return nil
}

// sensitive reports whether a classified literal is above public or tagged. An argument that was
// never classified (an earlier stage denied the call) counts as sensitive.
func (a *argInfo) sensitiveLiteral() bool {
	return !a.Classified || a.Label.Confidentiality != values.ConfPublic || len(a.Label.Tags) > 0
}

// LiteralContent returns the text of a sealed planner literal of a tool call, for an approval
// preview. Only literals stored sealed (above public) can be read; the text is authenticated
// against the call id and the parameter.
func (p *Pipeline) LiteralContent(ctx context.Context, toolCallID, param string) ([]byte, error) {
	var refs []byte
	if err := p.DB.Pool.QueryRow(ctx, `SELECT args_refs FROM tool_calls WHERE id = $1`, toolCallID).Scan(&refs); err != nil {
		return nil, fmt.Errorf("tool call args: %w", err)
	}
	var m map[string]struct {
		Sealed string `json:"literal_sealed"`
	}
	if err := json.Unmarshal(refs, &m); err != nil {
		return nil, fmt.Errorf("args_refs: %w", err)
	}
	e, ok := m[param]
	if !ok || e.Sealed == "" {
		return nil, fmt.Errorf("argument %q holds no sealed literal", param)
	}
	blob, err := base64.StdEncoding.DecodeString(e.Sealed)
	if err != nil {
		return nil, fmt.Errorf("sealed literal: %w", err)
	}
	raw, err := p.Values.OpenText(toolCallID+"/"+param, blob)
	if err != nil {
		return nil, err
	}
	var str string
	if json.Unmarshal(raw, &str) == nil {
		return []byte(str), nil
	}
	return raw, nil
}
