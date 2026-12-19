package pipeline

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"

	"github.com/jackc/pgx/v5"
	"go.opentelemetry.io/otel/trace"

	"github.com/senaa07/warden/firewall/internal/audit"
	"github.com/senaa07/warden/firewall/internal/governance"
	"github.com/senaa07/warden/firewall/internal/registry"
	"github.com/senaa07/warden/firewall/internal/telemetry"
	"github.com/senaa07/warden/firewall/internal/values"
)

// outCtx identifies the call whose output is being stored.
type outCtx struct {
	RunID, ToolCallID, Tool, User string
	BundleSHA                     []byte
}

// labelFrom builds a label from the output annotation; "$user" becomes the run's user. Tags of the
// whole output are part of the default label.
func labelFrom(o registry.OutputLabel, user string, forceUntrusted bool) (values.Label, error) {
	l := values.Label{Integrity: o.Integrity, Confidentiality: o.Confidentiality, Tags: slices.Clone(o.Tags)}
	if forceUntrusted {
		l.Integrity = values.Untrusted
	}
	l.Readers = readersOf(o.Readers, user)
	return l, l.Valid()
}

func readersOf(in []string, user string) []string {
	var out []string
	for _, r := range in {
		if r == "$user" {
			r = user
		}
		if !slices.Contains(out, r) {
			out = append(out, r)
		}
	}
	return out
}

// fieldLabel is a field's label: unset attributes inherit the output's default label, tags are
// the default's plus the field's.
func fieldLabel(base values.Label, f registry.FieldLabel, user string) (values.Label, error) {
	l := values.Label{Integrity: base.Integrity, Confidentiality: base.Confidentiality, Readers: slices.Clone(base.Readers), Tags: slices.Clone(base.Tags)}
	if f.Integrity != "" {
		l.Integrity = f.Integrity
	}
	if f.Confidentiality != "" {
		l.Confidentiality = f.Confidentiality
	}
	if len(f.Readers) > 0 {
		l.Readers = readersOf(f.Readers, user)
	}
	l.Tags = append(l.Tags, f.Tags...)
	return l, l.Valid()
}

// putOutput is S10 for a successful tool output, inside tx. Without field annotations it stores
// the content as one value. With them: forbidden fields are replaced by "<name/>" before anything
// is stored (the raw value is never written anywhere, and the decision row names only the path),
// each labelled field is also stored as its own child value, and the whole output's label is the
// join of the default and every labelled field present.
func (x *ToolExecutor) putOutput(ctx context.Context, tx pgx.Tx, oc outCtx, l values.Label, vtype string, content []byte, parents []string, govern bool) (string, error) {
	put := func(kind, ref string, lab values.Label, vt string, c []byte) (string, error) {
		return x.Values.Put(ctx, tx, values.NewValue{
			RunID: oc.RunID, ProducerKind: kind, ProducerRef: ref, Label: lab, ValueType: vt, Content: c, Parents: parents,
		})
	}
	whole := oc.Tool + "#" + oc.ToolCallID
	ann, ok := x.Output(oc.Tool)
	if !govern || !ok || len(ann.Fields) == 0 {
		return put("tool_output", whole, l, vtype, content)
	}
	names := make([]string, 0, len(ann.Fields))
	for p := range ann.Fields {
		names = append(names, p)
	}
	slices.Sort(names)
	fields := make([]governance.Field, 0, len(names))
	for _, p := range names {
		f := ann.Fields[p]
		fields = append(fields, governance.Field{Path: p, Forbidden: f.Forbidden, Key: f})
	}
	res, err := governance.Process(content, fields)
	if err != nil {
		return "", err
	}
	labels := []values.Label{l}
	type child struct {
		c   governance.Child
		lab values.Label
	}
	var kids []child
	for _, c := range res.Children {
		lab, err := fieldLabel(l, c.Key.(registry.FieldLabel), oc.User)
		if err != nil {
			return "", fmt.Errorf("field %s label: %w", c.Field, err)
		}
		kids = append(kids, child{c, lab})
		labels = append(labels, lab)
	}
	if len(res.Mismatch) > 0 {
		// The output is not shaped like its annotation: label the whole output with the maximum of
		// every governed field (their confidentiality, readers and tags), whether or not it was found.
		for _, p := range names {
			f := ann.Fields[p]
			if f.Forbidden {
				continue
			}
			lab, err := fieldLabel(l, f, oc.User)
			if err != nil {
				return "", fmt.Errorf("field %s label: %w", p, err)
			}
			labels = append(labels, lab)
		}
	}
	whl, err := x.Values.JoinLabels(ctx, tx, labels...)
	if err != nil {
		return "", fmt.Errorf("join labels: %w", err)
	}
	whl.Endorsed = false
	vt := "json"
	if res.NotJSON {
		vt = "text"
	}
	id, err := put("tool_output", whole, whl, vt, res.Content)
	if err != nil {
		return "", err
	}
	for _, k := range kids {
		if _, err := put("tool_output_field", oc.ToolCallID+"#"+k.c.Path, k.lab, "json", k.c.Content); err != nil {
			return "", err
		}
	}
	if len(res.Forbidden) > 0 || len(res.Mismatch) > 0 {
		var reasons []string
		for _, p := range res.Forbidden {
			reasons = append(reasons, "FIELD_FORBIDDEN:"+p)
		}
		if res.ForbiddenMore > 0 {
			reasons = append(reasons, fmt.Sprintf("FIELD_FORBIDDEN:+%d more", res.ForbiddenMore))
		}
		for _, m := range capList(res.Mismatch, 20) {
			reasons = append(reasons, "FIELD_SHAPE_MISMATCH:"+m)
		}
		red, err := json.Marshal(map[string]any{"tool": oc.Tool, "forbidden_fields": res.Forbidden, "shape_mismatches": len(res.Mismatch)})
		if err != nil {
			return "", err
		}
		sum := sha256.Sum256(red)
		if _, err := audit.Append(ctx, tx, audit.Decision{
			RunID: oc.RunID, ToolCallID: oc.ToolCallID, Stage: "S10", Effect: "allow_redacted", Reasons: reasons,
			BundleSHA: oc.BundleSHA, InputSHA256: sum[:], InputRedacted: red,
		}); err != nil {
			return "", err
		}
		// the output was stripped of forbidden fields: say so on the execute span (a count only)
		sp := trace.SpanFromContext(ctx)
		sp.SetAttributes(telemetry.Meta("fields_removed", strconv.Itoa(len(res.Forbidden)+res.ForbiddenMore)))
		telemetry.Flag(sp, "WARNING", "redactions applied: forbidden output fields removed")
	}
	return id, nil
}

func capList(l []string, n int) []string {
	if len(l) <= n {
		return l
	}
	return append(slices.Clone(l[:n]), fmt.Sprintf("+%d more", len(l)-n))
}
