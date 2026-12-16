package telemetry

import (
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

func TestMetrics(t *testing.T) {
	reg := prometheus.NewRegistry()
	m := NewMetrics(reg)
	m.Decision("deny", "SINK_INTEGRITY", 0.004)
	m.Decision("allow", "", 0.002)
	m.ToolCall("mail.send_email", "succeeded")
	if v := testutil.ToFloat64(m.Decisions.WithLabelValues("deny", "SINK_INTEGRITY")); v != 1 {
		t.Fatalf("deny=%v", v)
	}
	if v := testutil.ToFloat64(m.Decisions.WithLabelValues("allow", "none")); v != 1 {
		t.Fatalf("allow=%v", v)
	}
	if v := testutil.ToFloat64(m.ToolCalls.WithLabelValues("mail.send_email", "succeeded")); v != 1 {
		t.Fatalf("tool calls=%v", v)
	}
	if n, err := testutil.GatherAndCount(reg, "warden_decision_latency_seconds"); err != nil || n != 1 {
		t.Fatalf("latency %d %v", n, err)
	}
	var nilM *Metrics
	nilM.Decision("allow", "", 0)
	nilM.ToolCall("x", "y")
}
