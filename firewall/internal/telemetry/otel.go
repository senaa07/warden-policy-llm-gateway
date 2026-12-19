// Package telemetry exports OpenTelemetry traces to Langfuse over OTLP/HTTP.
package telemetry

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	semconv "go.opentelemetry.io/otel/semconv/v1.37.0"
	"go.opentelemetry.io/otel/trace"

	"github.com/senaa07/warden/firewall/internal/config"
)

const (
	// ServiceName is the OTel service.name reported for the firewall.
	ServiceName = "warden-firewall"
	tracerName  = "github.com/senaa07/warden/firewall"
)

// Setup installs the global tracer provider and W3C propagator. With no Langfuse
// keys or host configured it leaves the no-op provider in place so the firewall
// still starts. The returned shutdown flushes pending spans.
func Setup(ctx context.Context, cfg config.Config) (func(context.Context) error, error) {
	otel.SetTextMapPropagator(propagation.TraceContext{})
	if cfg.LangfuseHost == "" || cfg.LangfusePublicKey == "" || cfg.LangfuseSecretKey == "" {
		return func(context.Context) error { return nil }, nil
	}
	auth := base64.StdEncoding.EncodeToString([]byte(cfg.LangfusePublicKey + ":" + cfg.LangfuseSecretKey))
	exp, err := otlptracehttp.New(ctx,
		otlptracehttp.WithEndpointURL(strings.TrimRight(cfg.LangfuseHost, "/")+"/api/public/otel/v1/traces"),
		otlptracehttp.WithHeaders(map[string]string{"Authorization": "Basic " + auth}),
	)
	if err != nil {
		return nil, fmt.Errorf("otlp exporter: %w", err)
	}
	tp := sdktrace.NewTracerProvider(
		sdktrace.WithBatcher(exp),
		sdktrace.WithResource(resource.NewSchemaless(semconv.ServiceName(ServiceName))),
	)
	otel.SetTracerProvider(tp)
	return tp.Shutdown, nil
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) {
	w.status = code
	w.ResponseWriter.WriteHeader(code)
}

// Middleware continues an incoming W3C trace (traceparent) and wraps each request in a server span.
func Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" || r.URL.Path == "/readyz" { // probes would drown real traces
			next.ServeHTTP(w, r)
			return
		}
		normalizeTraceparent(r.Header)
		ctx := otel.GetTextMapPropagator().Extract(r.Context(), propagation.HeaderCarrier(r.Header))
		op := &operation{}
		ctx = context.WithValue(ctx, opKey{}, op)
		root := !trace.SpanContextFromContext(ctx).IsValid() // no incoming trace: this span starts one
		ctx, span := otel.Tracer(tracerName).Start(ctx, r.Method+" "+r.URL.Path,
			trace.WithSpanKind(trace.SpanKindServer),
			trace.WithAttributes(
				attribute.String("http.request.method", r.Method),
				attribute.String("url.path", r.URL.Path),
			))
		defer span.End()
		sw := &statusWriter{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(sw, r.WithContext(ctx))
		name := SpanName(r.Method, r.URL.Path, op.detail) // by operation, never by id
		span.SetName(name)
		if root {
			span.SetAttributes(attribute.String("langfuse.trace.name", name)) // else the trace shows as "Unknown"
		}
		span.SetAttributes(attribute.Int("http.response.status_code", sw.status))
		if op.user != "" {
			span.SetAttributes(RunAttrs(op.user, op.session)...)
		}
		if op.flag != "" {
			Flag(span, op.level, op.flag)
		}
		if sw.status >= http.StatusInternalServerError {
			span.SetStatus(codes.Error, http.StatusText(sw.status))
		}
	})
}

// normalizeTraceparent clears trace-flag bits other than "sampled". Newer Python OTel SDKs emit the
// W3C level-2 "random trace id" bit (flags 03), which the Go propagator rejects, orphaning the trace.
func normalizeTraceparent(h http.Header) {
	tp := h.Get("traceparent")
	const flagsAt = len("00-") + 32 + len("-") + 16 + len("-") // version 00 only
	if len(tp) != flagsAt+2 || !strings.HasPrefix(tp, "00-") {
		return
	}
	flags, err := strconv.ParseUint(tp[flagsAt:], 16, 8)
	if err != nil {
		return
	}
	h.Set("traceparent", tp[:flagsAt]+fmt.Sprintf("%02x", flags&1))
}

type opKey struct{}

type operation struct{ detail, user, session, level, flag string }

// SetOperationDetail adds a short label (a tool name) to the request's span name. Identifiers only,
// never content. A no-op outside Middleware.
func SetOperationDetail(ctx context.Context, detail string) {
	op, ok := ctx.Value(opKey{}).(*operation)
	if !ok {
		return
	}
	clean := strings.Map(func(r rune) rune {
		if r == '_' || r == '.' || r == '-' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' {
			return r
		}
		return -1
	}, detail)
	if len(clean) > 64 {
		clean = clean[:64]
	}
	op.detail = clean
}

// pathWords are the fixed words of the API paths; every other segment is an id.
var pathWords = map[string]bool{
	"v1": true, "admin": true, "values": true, "derive": true, "content": true, "toolcalls": true,
	"result": true, "runs": true, "start": true, "reissue": true, "end": true, "approvals": true,
	"decide": true, "tools": true, "sync": true, "approve": true, "diff": true, "agents": true,
	"revoke": true, "restore": true, "policy": true, "activate": true, "egress": true,
	"authorize": true, "events": true, "whoami": true, "audit": true, "verify": true,
	"anchor": true, "debug": true, "sandbox-probe": true,
}

var operations = map[string]string{
	"POST /v1/toolcalls":             "decide",
	"POST /v1/toolcalls/{id}/result": "tool result",
	"POST /v1/values/derive":         "derive value",
	"GET /v1/values/{id}":            "value meta",
	"GET /v1/values/{id}/content":    "value content",
	"POST /v1/runs/{id}/start":       "start run",
	"POST /v1/runs/{id}/reissue":     "reissue capability",
	"POST /v1/runs/{id}/end":         "end run",
	"POST /v1/egress/authorize":      "egress check",
	"POST /v1/egress/events":         "egress event",
	"GET /v1/approvals":              "list approvals",
	"GET /v1/approvals/{id}":         "get approval",
	"POST /v1/approvals/{id}/decide": "decide approval",
	"GET /admin/audit/verify":        "verify audit",
	"POST /v1/debug/sandbox-probe":   "sandbox probe",
	"GET /v1/whoami":                 "whoami",
}

// SpanName names a request span by what it does ("firewall · value content"), not by its URL: the
// ids in a path are replaced, so the names of all spans stay a small fixed set.
func SpanName(method, path, detail string) string {
	segs := strings.Split(strings.Trim(path, "/"), "/")
	for i, s := range segs {
		if !pathWords[s] {
			segs[i] = "{id}"
		}
	}
	key := method + " /" + strings.Join(segs, "/")
	name, ok := operations[key]
	if !ok {
		name = key
	}
	if detail != "" {
		name += " " + detail
	}
	return "firewall \u00b7 " + name
}

// SetFlag marks the request's span (WARNING or ERROR with a short status message), e.g. an egress
// denial. A no-op outside Middleware.
func SetFlag(ctx context.Context, level, message string) {
	if op, ok := ctx.Value(opKey{}).(*operation); ok {
		op.level, op.flag = level, message
	}
}
