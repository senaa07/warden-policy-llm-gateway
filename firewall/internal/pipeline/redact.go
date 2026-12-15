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

// CodeTagRedactionFailed denies a call whose tagged data could not be removed from an argument:
// it was found (for instance percent-encoded) in a form the replacement cannot rewrite.
const CodeTagRedactionFailed = "TAG_REDACTION_FAILED"

var (
	errRedactionFailed = errors.New("tagged content remains after redaction")
	errRedactionBad    = errors.New("malformed redaction")
)

// applyRedactions performs the policy's tag redactions ("<tag>:<param>") on the call's arguments.
// An argument that is itself a tool output (or one of its fields) carrying the tag is replaced
// whole by "<tag/>". Otherwise the content of every run value carrying the tag in its own tags
// (the argument's lineage and the rest of the run; not the argument itself) is replaced inside the
// argument, ASCII case-insensitively. A redaction is only recorded (c.RedactedReasons,
// c.Redacted) when something was replaced; afterwards the argument is re-scanned in normalised
// form (case-folded, percent-decoded, like the embedded-value detection) and any remaining tagged
// content is an error: the call must not run with data the policy says must not leave.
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
			return fmt.Errorf("%w: %q does not name a tag and an argument", errRedactionBad, r)
		}
		cur := a.JSON
		if prev, done := c.Redacted[param]; done {
			cur = prev
		}
		out, changed, err := p.redactArg(ctx, c, a, cur, tag)
		if err != nil {
			return err
		}
		if !changed {
			continue
		}
		c.Redacted[param] = out
		c.RedactedReasons = append(c.RedactedReasons, "TAG_REDACTED:"+tag+":"+param)
	}
	return nil
}

func (p *Pipeline) redactArg(ctx context.Context, c *Call, a *argInfo, cur any, tag string) (any, bool, error) {
	if a.ValueID != "" {
		m, err := p.Values.Meta(ctx, a.ValueID)
		if err != nil {
			return nil, false, fmt.Errorf("redaction meta: %w", err)
		}
		if slices.Contains(m.Label.Tags, tag) && (m.ProducerKind == "tool_output" || m.ProducerKind == "tool_output_field") {
			return governance.Placeholder(tag), true, nil // the argument is itself the tagged data
		}
	}
	tagged, err := p.Values.Tagged(ctx, c.Req.RunID, tag)
	if err != nil {
		return nil, false, err
	}
	var secrets []string
	for _, v := range tagged {
		if v.ID == a.ValueID {
			continue // a derived argument is rewritten, not replaced by its own tag
		}
		if s := secretText(v.ValueType, v.Content); s != "" {
			secrets = append(secrets, s)
		}
	}
	if len(secrets) == 0 {
		return cur, false, nil
	}
	// Aho-Corasick over the lowercased secrets finds which occur in the argument at all.
	lowered := make([]string, len(secrets))
	for i, s := range secrets {
		lowered[i] = strings.ToLower(s)
	}
	m := newMatcher(lowered)
	var texts []string
	collectStrings(cur, &texts)
	hit := map[int]bool{}
	for _, t := range texts {
		for i := range m.find(strings.ToLower(t)) {
			hit[i] = true
		}
	}
	var present []string
	for i, s := range secrets {
		if hit[i] {
			present = append(present, s)
		}
	}
	out, changed := governance.RedactAny(cur, present, tag)
	if governance.Residual(out, secrets, tag) {
		return nil, false, errRedactionFailed
	}
	return out, changed, nil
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
