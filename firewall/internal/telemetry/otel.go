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
		ctx, span := otel.Tracer(tracerName).Start(ctx, r.Method+" "+r.URL.Path,
			trace.WithSpanKind(trace.SpanKindServer),
			trace.WithAttributes(
				attribute.String("http.request.method", r.Method),
				attribute.String("url.path", r.URL.Path),
			))
		defer span.End()
		sw := &statusWriter{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(sw, r.WithContext(ctx))
		span.SetAttributes(attribute.Int("http.response.status_code", sw.status))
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
