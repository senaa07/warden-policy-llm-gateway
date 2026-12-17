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
