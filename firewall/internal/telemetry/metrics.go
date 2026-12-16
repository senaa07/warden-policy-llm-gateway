package telemetry

import "github.com/prometheus/client_golang/prometheus"

// Metrics are the decision pipeline's Prometheus metrics (spec 11, S11). Labels are bounded:
// effect is allow|deny|require_approval, code is a stage or policy code, tool is an approved
// registry name (calls to unregistered tools carry no tool label), status is a tool_calls status.
type Metrics struct {
	Decisions *prometheus.CounterVec
	Latency   prometheus.Histogram
	ToolCalls *prometheus.CounterVec
}

// NewMetrics creates the metrics and registers them on reg.
func NewMetrics(reg prometheus.Registerer) *Metrics {
	m := &Metrics{
		Decisions: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "warden_decisions_total", Help: "Policy decisions by effect and code (code is none for allow and approval).",
		}, []string{"effect", "code"}),
		Latency: prometheus.NewHistogram(prometheus.HistogramOpts{
			Name: "warden_decision_latency_seconds", Help: "Time from request to committed decision (S0-S7).",
			Buckets: []float64{.001, .002, .004, .008, .016, .032, .064, .128, .256, .512, 1},
		}),
		ToolCalls: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "warden_tool_calls_total", Help: "Tool call status transitions: blocked, pending_approval, decided, succeeded, failed.",
		}, []string{"tool", "status"}),
	}
	reg.MustRegister(m.Decisions, m.Latency, m.ToolCalls)
	return m
}

// Decision records one committed decision. Safe on a nil Metrics.
func (m *Metrics) Decision(effect, code string, seconds float64) {
	if m == nil {
		return
	}
	if code == "" {
		code = "none"
	}
	m.Decisions.WithLabelValues(effect, code).Inc()
	m.Latency.Observe(seconds)
}

// ToolCall records a tool call entering status. Safe on a nil Metrics.
func (m *Metrics) ToolCall(tool, status string) {
	if m == nil {
		return
	}
	m.ToolCalls.WithLabelValues(tool, status).Inc()
}
