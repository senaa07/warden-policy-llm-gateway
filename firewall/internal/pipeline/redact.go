package pipeline

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/senaa07/warden/firewall/internal/governance"
)

// CodeTagRedactionUnsupported denies a call that needs tag redaction but whose arguments the
// firewall cannot rewrite (executor=external: the caller runs the tool with its own arguments).
const CodeTagRedactionUnsupported = "TAG_REDACTION_UNSUPPORTED"

// applyRedactions performs the policy's tag redactions ("<tag>:<param>") on the call's arguments:
// every occurrence of the content of a value that carries the tag (in its own tags) inside the
// argument is replaced by "<tag/>". An argument that is itself a tagged root value (no parents) is
// replaced whole. The result goes to c.Redacted (what the tool receives) and c.RedactedReasons
// (the audit reasons TAG_REDACTED:<tag>:<param>). Any failure is an error: the call must not run
// with unredacted data.
func (p *Pipeline) applyRedactions(ctx context.Context, c *Call) error {
	if len(c.Decision.Redactions) == 0 {
		return nil
	}
	if c.Executor == "external" {
		return errors.New("tag redaction cannot be applied to an externally executed call")
	}
	c.Redacted = map[string]any{}
	c.RedactedReasons = nil
	for _, r := range slices.Sorted(slices.Values(c.Decision.Redactions)) {
		tag, param, ok := strings.Cut(r, ":")
		a := c.Args[param]
		if !ok || a == nil {
			return fmt.Errorf("redaction %q does not name a tag and an argument", r)
		}
		cur := a.JSON
		if prev, done := c.Redacted[param]; done {
			cur = prev
		}
		out, err := p.redactArg(ctx, c, a, cur, tag)
		if err != nil {
			return err
		}
		c.Redacted[param] = out
		c.RedactedReasons = append(c.RedactedReasons, "TAG_REDACTED:"+tag+":"+param)
	}
	return nil
}

func (p *Pipeline) redactArg(ctx context.Context, c *Call, a *argInfo, cur any, tag string) (any, error) {
	if a.ValueID != "" {
		m, err := p.Values.Meta(ctx, a.ValueID)
		if err != nil {
			return nil, fmt.Errorf("redaction meta: %w", err)
		}
		if len(m.Parents) == 0 && slices.Contains(m.Label.Tags, tag) {
			return governance.Placeholder(tag), nil // the argument is itself the tagged data
		}
	}
	tagged, err := p.Values.Tagged(ctx, c.Req.RunID, tag)
	if err != nil {
		return nil, err
	}
	var secrets []string
	for _, v := range tagged {
		if v.ID == a.ValueID {
			continue // a derived argument is rewritten, not replaced by its own tag
		}
		secrets = append(secrets, secretText(v.ValueType, v.Content))
	}
	if len(secrets) == 0 {
		return cur, nil
	}
	// Aho-Corasick over the secrets finds which occur in the argument at all.
	m := newMatcher(secrets)
	var texts []string
	collectStrings(cur, &texts)
	hit := map[int]bool{}
	for _, t := range texts {
		for i := range m.find(t) {
			hit[i] = true
		}
	}
	var present []string
	for i, s := range secrets {
		if hit[i] && s != "" {
			present = append(present, s)
		}
	}
	if len(present) == 0 {
		return cur, nil
	}
	out, _ := governance.RedactAny(cur, present, tag)
	return out, nil
}

// secretText is the text a tagged value's content takes inside other text: a JSON string is its
// decoded string, anything else its stored text.
func secretText(valueType string, content []byte) string {
	if valueType == "json" {
		var s string
		if err := json.Unmarshal(content, &s); err == nil {
			return s
		}
	}
	return string(content)
}

func collectStrings(v any, out *[]string) {
	switch t := v.(type) {
	case string:
		*out = append(*out, t)
	case []any:
		for _, e := range t {
			collectStrings(e, out)
		}
	case map[string]any:
		for _, e := range t {
			collectStrings(e, out)
		}
	}
}
