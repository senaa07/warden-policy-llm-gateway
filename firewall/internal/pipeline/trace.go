package pipeline

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strconv"
	"strings"

	"go.opentelemetry.io/otel/trace"

	"github.com/senaa07/warden/firewall/internal/policy"
	"github.com/senaa07/warden/firewall/internal/telemetry"
	"github.com/senaa07/warden/firewall/internal/values"
)

// Everything below feeds Langfuse spans and only reads call state: labels, codes, counts and
// names from the tool schema or the bundle. Never an argument value, a recipient, a URL or text.

// toolOf is the tool's name once the registry has pinned it, else a fixed word.
func toolOf(c *Call) string {
	if c.Pin == nil {
		return "unknown"
	}
	return telemetry.Clean(c.Req.Tool, 64)
}

// labelSummary is a label as JSON: integrity, confidentiality, tags, reader count and group names.
func labelSummary(l values.Label) string {
	named := slices.Concat(values.Clauses(l.Readers)...) // nil for public readers
	slices.Sort(named)
	named = slices.Compact(named)
	groups := []string{}
	for _, r := range named {
		if strings.HasPrefix(r, "group:") && len(groups) < 5 {
			groups = append(groups, telemetry.Clean(r, 40))
		}
	}
	readers := len(named)
	if slices.Contains(l.Readers, values.Public) {
		readers = 1
	}
	tags := []string{}
	for _, t := range l.Tags {
		tags = append(tags, telemetry.Clean(t, 30))
	}
	b, _ := json.Marshal(map[string]any{
		"integrity": telemetry.Clean(l.Integrity, 20), "confidentiality": telemetry.Clean(l.Confidentiality, 20),
		"tags": tags, "readers": readers, "groups": groups,
	})
	return string(b)
}

// schemaProps are the argument names the tool's own schema declares.
func schemaProps(c *Call) map[string]bool {
	out := map[string]bool{}
	if c.Pin == nil {
		return out
	}
	var s struct {
		Properties map[string]json.RawMessage `json:"properties"`
	}
	if json.Unmarshal(c.Pin.InputSchema, &s) == nil {
		for k := range s.Properties {
			out[k] = true
		}
	}
	return out
}

// argSummary lists each argument by schema name with its label; a name the schema does not know
// (the caller chose it) shows as "?".
func argSummary(c *Call) string {
	props := schemaProps(c)
	names := make([]string, 0, len(c.Args))
	for n := range c.Args {
		names = append(names, n)
	}
	slices.Sort(names)
	items := []json.RawMessage{}
	for _, n := range names {
		a := c.Args[n]
		if a == nil || len(items) >= 12 {
			continue
		}
		name := "?"
		if props[n] {
			name = telemetry.Clean(n, 40)
		}
		src := "value"
		if a.Literal {
			src = "literal"
		}
		nb, _ := json.Marshal(name)
		items = append(items, json.RawMessage(`{"name":`+string(nb)+`,"source":"`+src+`","label":`+labelSummary(a.Label)+`}`))
	}
	b, _ := json.Marshal(items)
	return string(b)
}

func reasonCodes(reasons []string) []string {
	out := []string{}
	for _, r := range reasons {
		if c := telemetry.Clean(CodeOfReason(r), 64); c != "" && !slices.Contains(out, c) {
			out = append(out, c)
		}
	}
	slices.Sort(out)
	return out
}

// traceDecision records the decision on the policy.decision span: level (ERROR for a deny, WARNING
// for an approval or a redaction), status message, structured metadata and a content-free input
// and output summary. Best effort by construction: attributes only.
func (p *Pipeline) traceDecision(ctx context.Context, c *Call, effect, code, stage string, reasons []string, decisionID int64, approvalID string) {
	span := trace.SpanFromContext(ctx)
	if !span.IsRecording() {
		return
	}
	rc := reasonCodes(reasons)
	if c.Authenticated { // a call that failed S1 must not put its claimed run's user on any span
		span.SetAttributes(telemetry.RunAttrs(c.Run.User, c.Req.RunID)...)
		telemetry.SetRun(ctx, c.Run.User, c.Req.RunID)
	}
	bundle, version := "", ""
	if c.Engine != nil {
		bundle, version = c.Engine.Bundle().Name, c.Engine.Bundle().Version
	}
	sha := hex.EncodeToString(c.Run.BundleSHA)
	if len(sha) > 12 {
		sha = sha[:12]
	}
	risk := ""
	if c.Pin != nil {
		risk = c.Pin.Risk
	}
	redactions := []string{}
	if effect == policy.EffectAllow {
		for _, r := range c.RedactedReasons { // "TAG_REDACTED:<tag>:<param>": the tag only
			if parts := strings.SplitN(r, ":", 3); len(parts) == 3 {
				redactions = append(redactions, telemetry.Clean(parts[1], 30))
			}
		}
	}
	slices.Sort(redactions)
	span.SetAttributes(
		telemetry.Meta("tool", toolOf(c)), telemetry.Meta("risk_tier", risk), telemetry.Meta("decision", effect),
		telemetry.Meta("code", code), telemetry.Meta("stage", stage), telemetry.Meta("reasons", strings.Join(rc, ",")),
		telemetry.Meta("policy", bundle), telemetry.Meta("policy_version", version), telemetry.Meta("bundle_sha", sha),
		telemetry.Meta("approval_id", approvalID), telemetry.Meta("granted_by_approval", func() string {
			if c.Approval != nil {
				return c.Approval.ID
			}
			return ""
		}()),
		telemetry.Meta("redactions", strings.Join(redactions, ",")), telemetry.Meta("step", strconv.Itoa(c.Req.Step)),
		telemetry.Meta("executor", c.Executor), telemetry.Meta("n_args", strconv.Itoa(len(c.Args))),
		telemetry.Meta("latency_ms", strconv.FormatInt(c.Latency.Milliseconds(), 10)),
		telemetry.Meta("decision_id", strconv.FormatInt(decisionID, 10)),
	)
	in, _ := json.Marshal(toolOf(c))
	span.SetAttributes(telemetry.Input(`{"tool":` + string(in) + `,"args":` + argSummary(c) + `}`))
	ob, _ := json.Marshal(map[string]any{"decision": effect, "code": code, "stage": stage, "reasons": rc, "redactions": redactions})
	span.SetAttributes(telemetry.Output(string(ob)))
	switch {
	case effect == policy.EffectDeny:
		telemetry.Flag(span, "ERROR", code+": "+SafeMessage(code))
	case effect == policy.EffectRequireApproval:
		telemetry.Flag(span, "WARNING", "approval required: "+strings.Join(rc, ","))
	case len(redactions) > 0:
		telemetry.Flag(span, "WARNING", "redactions applied: "+strings.Join(redactions, ","))
	}
}
