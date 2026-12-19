package telemetry

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/propagation"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"github.com/senaa07/warden/firewall/internal/config"
)

// Traces continue from a valid traceparent and a bad one is normalised.
func TestTraceparent(t *testing.T) {
	t.Run("middleware continues the trace", func(t *testing.T) {
		exp := tracetest.NewInMemoryExporter()
		tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exp))
		prevTP, prevProp := otel.GetTracerProvider(), otel.GetTextMapPropagator()
		otel.SetTracerProvider(tp)
		otel.SetTextMapPropagator(propagation.TraceContext{})
		t.Cleanup(func() {
			otel.SetTracerProvider(prevTP)
			otel.SetTextMapPropagator(prevProp)
		})

		h := Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		}))
		req := httptest.NewRequest(http.MethodGet, "/v1/whoami", nil)
		req.Header.Set("traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
		h.ServeHTTP(httptest.NewRecorder(), req)

		spans := exp.GetSpans()
		if len(spans) != 1 {
			t.Fatalf("want 1 span, got %d", len(spans))
		}
		if got := spans[0].SpanContext.TraceID().String(); got != "4bf92f3577b34da6a3ce929d0e0e4736" {
			t.Fatalf("trace id %s not continued", got)
		}
	})

	t.Run("normalize", func(t *testing.T) {
		const base = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-"
		for in, want := range map[string]string{"03": "01", "01": "01", "02": "00", "00": "00"} {
			h := http.Header{"Traceparent": {base + in}}
			normalizeTraceparent(h)
			if got := h.Get("traceparent"); got != base+want {
				t.Errorf("flags %s: got %s, want %s", in, got, base+want)
			}
		}
		h := http.Header{"Traceparent": {"garbage"}}
		normalizeTraceparent(h)
		if h.Get("traceparent") != "garbage" {
			t.Error("malformed header must be left alone")
		}
	})
}

func TestSetupNoKeysIsNoop(t *testing.T) {
	shutdown, err := Setup(t.Context(), config.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := shutdown(t.Context()); err != nil {
		t.Fatal(err)
	}
}

// Spans are named by operation, never by the ids in the path, and a tool name is added only
// after cleaning.
func TestSpanName(t *testing.T) {
	for _, c := range []struct{ method, path, detail, want string }{
		{"POST", "/v1/toolcalls", "mail.send_email", "firewall \u00b7 decide mail.send_email"},
		{"GET", "/v1/values/v_01ABC/content", "", "firewall \u00b7 value content"},
		{"POST", "/v1/egress/authorize", "", "firewall \u00b7 egress check"},
		{"GET", "/admin/tools/tdef_9/diff", "", "firewall \u00b7 GET /admin/tools/{id}/diff"},
	} {
		if got := SpanName(c.method, c.path, c.detail); got != c.want {
			t.Errorf("SpanName(%s %s) = %q, want %q", c.method, c.path, got, c.want)
		}
	}
	h := Middleware(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		SetOperationDetail(r.Context(), "a b\nc")
	}))
	exp := tracetest.NewInMemoryExporter()
	prev := otel.GetTracerProvider()
	otel.SetTracerProvider(sdktrace.NewTracerProvider(sdktrace.WithSyncer(exp)))
	t.Cleanup(func() { otel.SetTracerProvider(prev) })
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/v1/toolcalls", nil))
	if got := exp.GetSpans()[0].Name; got != "firewall \u00b7 decide abc" {
		t.Errorf("middleware span name = %q", got)
	}
}

// The request span carries the run's user and session and a flag, all cleaned to a closed charset.
func TestRunAttributesAndFlag(t *testing.T) {
	h := Middleware(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		SetRun(r.Context(), "priya", "run_1")
		SetFlag(r.Context(), "ERROR", "EGRESS_DENIED: evil.io\n<script>")
	}))
	exp := tracetest.NewInMemoryExporter()
	prev := otel.GetTracerProvider()
	otel.SetTracerProvider(sdktrace.NewTracerProvider(sdktrace.WithSyncer(exp)))
	t.Cleanup(func() { otel.SetTracerProvider(prev) })
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/v1/egress/authorize", nil))
	got := map[string]string{}
	for _, kv := range exp.GetSpans()[0].Attributes {
		got[string(kv.Key)] = kv.Value.Emit()
	}
	if got["user.id"] != "priya" || got["session.id"] != "run_1" || got["langfuse.observation.level"] != "ERROR" {
		t.Errorf("attributes = %v", got)
	}
	if m := got["langfuse.observation.status_message"]; m != "EGRESS_DENIED: evil.ioscript" {
		t.Errorf("status message not cleaned: %q", m)
	}
}
