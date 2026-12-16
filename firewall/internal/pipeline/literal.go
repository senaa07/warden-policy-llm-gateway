package pipeline

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"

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

// classifyLiteral labels one planner literal. The classifier's answer (label, source, generated
// reason) is kept on the argument for the audit row and the approval; the text never leaves the
// call. Numbers go through the rules as their decimal text, object keys in sorted order.
func (p *Pipeline) classifyLiteral(ctx context.Context, c *Call, name string, a *argInfo) *Deny {
	text, err := literals.TextOf(c.Req.Args[name].Literal)
	if err != nil {
		return deny(CodeLabelFailed, fmt.Errorf("literal text: %w", err), CodeLabelFailed+":"+name)
	}
	if text == "" {
		// booleans and null carry no text to classify
		a.Label = values.Label{Integrity: values.Trusted, Confidentiality: values.ConfPublic, Readers: []string{values.Public}, Tags: []string{}}
		a.Classified, a.Source, a.Reason = true, string(literals.SourceRules), "rules: public []"
		return nil
	}
	b, err := p.literalBundle(ctx, c.Run.BundleSHA)
	if err != nil {
		return deny(CodeBundleUnavailable, fmt.Errorf("literal bundle: %w", err))
	}
	var opts []literals.Option
	if s, ok := c.sink(name); ok && s.Kind == "recipient" {
		opts = append(opts, literals.Recipient())
		a.recipient = true
	}
	a.bundle = b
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

// classifyLiterals classifies all planner literals of a call concurrently (bounded), under one
// overall budget (the classifier timeout): the call's latency is that of the slowest literal, not
// their sum. The first failure in argument order wins.
func (p *Pipeline) classifyLiterals(ctx context.Context, c *Call) *Deny {
	var names []string
	for name, a := range c.Args {
		if a.Literal {
			names = append(names, name)
		}
	}
	if len(names) == 0 {
		return nil
	}
	slices.Sort(names)
	if p.Literals != nil {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, p.Literals.Budget())
		defer cancel()
	}
	denies := make([]*Deny, len(names))
	var wg sync.WaitGroup
	sem := make(chan struct{}, maxConcurrentLiterals)
	for i, name := range names {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			denies[i] = p.classifyLiteral(ctx, c, name, c.Args[name])
		}()
	}
	wg.Wait()
	for _, d := range denies {
		if d != nil {
			return d
		}
	}
	return nil
}

// maxConcurrentLiterals bounds the parallel classifier requests of one call.
const maxConcurrentLiterals = 4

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
