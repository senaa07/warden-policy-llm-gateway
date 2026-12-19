package telemetry

import (
	"context"
	"strings"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"
)

// Langfuse OTLP attribute names (the installed server maps them onto observation fields).
const (
	attrUser    = "user.id"
	attrSession = "session.id"
	attrLevel   = "langfuse.observation.level"
	attrStatus  = "langfuse.observation.status_message"
	attrInput   = "langfuse.observation.input"
	attrOutput  = "langfuse.observation.output"
	attrMeta    = "langfuse.observation.metadata."
)

// Clean keeps only a closed charset (letters, digits and _ . : / , + = space -) and at most max
// characters: every value that reaches a span goes through it, so no content can pass as a label.
func Clean(s string, limit int) string {
	out := strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9',
			r == '_', r == '.', r == ':', r == '/', r == ',', r == '+', r == '=', r == ' ', r == '-':
			return r
		}
		return -1
	}, s)
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

// Meta is one observation metadata entry (a cleaned short value).
func Meta(key, value string) attribute.KeyValue {
	return attribute.String(attrMeta+key, Clean(value, 120))
}

// Input fills the observation's input pane with a content-free JSON summary the caller built from
// labels, codes and counts only.
func Input(json string) attribute.KeyValue { return attribute.String(attrInput, json) }

// Output is Input for the output pane.
func Output(json string) attribute.KeyValue { return attribute.String(attrOutput, json) }

// Flag marks the observation WARNING (approval, redaction) or ERROR (deny, failure) with a short
// status message (a code and the fixed safe message, never a free text).
func Flag(span trace.Span, level, message string) {
	span.SetAttributes(attribute.String(attrLevel, level), attribute.String(attrStatus, Clean(message, 200)))
}

// RunAttrs attributes a span to the run's user and session. The user comes from Warden's own run
// record, never from the caller.
func RunAttrs(user, session string) []attribute.KeyValue {
	return []attribute.KeyValue{attribute.String(attrUser, Clean(user, 64)), attribute.String(attrSession, Clean(session, 64))}
}

// SetRun records the run on the request's span (the HTTP server span the middleware opened) so it
// is attributed too. A no-op outside Middleware.
func SetRun(ctx context.Context, user, session string) {
	if op, ok := ctx.Value(opKey{}).(*operation); ok {
		op.user, op.session = user, session
	}
}
