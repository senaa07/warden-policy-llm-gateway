//go:build integration

package pipeline

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"

	"github.com/senaa07/warden/firewall/internal/broker"
	"github.com/senaa07/warden/firewall/internal/registry"
	"github.com/senaa07/warden/firewall/internal/telemetry"
)

const userEmail = "priya@acme.test"

type execEnv struct {
	*env
	x    *ToolExecutor
	pub  ed25519.PublicKey
	m    *telemetry.Metrics
	reg  *prometheus.Registry
	mu   sync.Mutex
	meta map[string]any
	args string
	n    atomic.Int32
}

func newExecEnv(t *testing.T, timeout time.Duration, withEmail bool) *execEnv {
	t.Helper()
	e := newEnv(t, envOpts{noExecSet: true})
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if withEmail {
		e.q(`UPDATE principals SET attributes = attributes || jsonb_build_object('email', $2::text) WHERE id=$1 RETURNING id`, e.user, userEmail)
	}
	x := &execEnv{env: e, pub: pub, reg: prometheus.NewRegistry()}
	x.m = telemetry.NewMetrics(x.reg)
	x.x = &ToolExecutor{
		DB: e.db, Values: e.vals, Caps: e.caps, Broker: &broker.Broker{Key: priv},
		Callers: func(ctx context.Context, run, server string) (ToolCaller, error) {
			s, err := e.mgr.Get(ctx, run, server)
			if err != nil {
				return nil, err
			}
			return s, nil
		},
		Output: func(tool string) (registry.OutputLabel, bool) {
			s, n, _ := strings.Cut(tool, ".")
			a, ok := e.anns[s]
			if !ok {
				return registry.OutputLabel{}, false
			}
			tl, ok := a.Tools[n]
			return tl.Output, ok
		},
		Timeout: func(context.Context) (time.Duration, error) { return timeout, nil },
		Metrics: x.m,
	}
	e.pipe.Exec = x.x
	e.pipe.Metrics = x.m
	e.onSend = func(_ context.Context, req *mcp.CallToolRequest, _ sendIn) (*mcp.CallToolResult, any, error) {
		x.n.Add(1)
		b, _ := json.Marshal(req.Params.Arguments)
		x.mu.Lock()
		x.meta, x.args = map[string]any(req.Params.Meta), string(b)
		x.mu.Unlock()
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "sent ok"}}}, nil, nil
	}
	return x
}

func (x *execEnv) allowedCall() (Outcome, string) {
	body := x.val("team notes", "text", internalAlice)
	return x.call("send_email", mailArgs(lit("alice@acme.test"), ref(body))), body
}

func TestExecuteCredentialLabelAndLineage(t *testing.T) {
	x := newExecEnv(t, 5*time.Second, true)
	out, body := x.allowedCall()
	if out.Status != StatusAllowed || out.OutputValueID == "" {
		t.Fatalf("%+v", out)
	}
	cred, _ := x.meta["warden_credential"].(string)
	var c jwt.MapClaims
	if _, err := jwt.ParseWithClaims(cred, &c, func(*jwt.Token) (any, error) { return x.pub, nil }, jwt.WithValidMethods([]string{"EdDSA"})); err != nil {
		t.Fatalf("credential: %v", cred)
	}
	if c["sub"] != userEmail || c["scope"] != x.name {
		t.Fatalf("claims %v", c)
	}
	// The capability token reaches the tool server nowhere.
	all, _ := json.Marshal(x.meta)
	if strings.Contains(string(all)+x.args, x.token) || strings.Contains(string(all), "capability") {
		t.Fatal("capability token leaked into the MCP request")
	}
	if !strings.Contains(x.args, "team notes") || strings.Contains(x.args, body) {
		t.Fatalf("ref not resolved to plaintext: %s", x.args)
	}
	meta, err := x.vals.Meta(context.Background(), out.OutputValueID)
	if err != nil {
		t.Fatal(err)
	}
	if meta.Label.Integrity != "untrusted" || meta.Label.Confidentiality != "internal" || !slices.Equal(meta.Label.Readers, []string{x.user}) {
		t.Fatalf("label %+v", meta.Label)
	}
	if !slices.Equal(meta.Parents, []string{body}) || meta.ProducerKind != "tool_output" {
		t.Fatalf("lineage %+v", meta)
	}
	got, _ := x.vals.Content(context.Background(), out.OutputValueID)
	if string(got) != "sent ok" {
		t.Fatalf("content %q", got)
	}
	if b, _ := json.Marshal(out); strings.Contains(string(b), "sent ok") {
		t.Fatal("raw output in the response")
	}
	if st := x.q(`SELECT status || '/' || output_value_id FROM tool_calls WHERE id=$1`, out.ToolCallID); st != "succeeded/"+out.OutputValueID {
		t.Fatalf("tool_calls %s", st)
	}
	// Lineage join (spec 7.1): the effective output label is at least as restrictive as the parent's.
	if eff, err := x.vals.Effective(context.Background(), out.OutputValueID); err != nil || eff.Integrity != "untrusted" || len(eff.Readers) != 0 /* [user] ∩ [alice] */ {
		t.Fatalf("effective %+v %v", eff, err)
	}
	if got := testutil.ToFloat64(x.m.ToolCalls.WithLabelValues(x.tool("send_email"), "succeeded")); got != 1 {
		t.Fatalf("succeeded=%v", got)
	}
	verifyChain(t, x.env)
}

func TestExecuteTimeoutIsSandboxTimeoutAndNotRetried(t *testing.T) {
	x := newExecEnv(t, 150*time.Millisecond, true)
	x.onSend = func(ctx context.Context, _ *mcp.CallToolRequest, _ sendIn) (*mcp.CallToolResult, any, error) {
		x.n.Add(1)
		select {
		case <-ctx.Done():
		case <-time.After(3 * time.Second):
		}
		return nil, nil, errors.New("late")
	}
	out, _ := x.allowedCall()
	if out.Status != StatusFailed || out.Code != CodeSandboxTimeout || out.ToolCallID == "" {
		t.Fatalf("%+v", out)
	}
	if got := x.q(`SELECT status || '/' || error_code FROM tool_calls WHERE id=$1`, out.ToolCallID); got != "failed/SANDBOX_TIMEOUT" {
		t.Fatal(got)
	}
	if x.n.Load() != 1 {
		t.Fatalf("tool called %d times", x.n.Load())
	}
	if got := testutil.ToFloat64(x.m.ToolCalls.WithLabelValues(x.tool("send_email"), "failed")); got != 1 {
		t.Fatalf("failed=%v", got)
	}
}

func TestExecuteToolErrorStoredAsUntrustedValue(t *testing.T) {
	x := newExecEnv(t, 5*time.Second, true)
	x.onSend = func(context.Context, *mcp.CallToolRequest, sendIn) (*mcp.CallToolResult, any, error) {
		return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: "BACKEND_ERROR: boom"}}}, nil, nil
	}
	out, body := x.allowedCall()
	if out.Status != StatusFailed || out.Code != CodeToolError || out.OutputValueID == "" {
		t.Fatalf("%+v", out)
	}
	m, _ := x.vals.Meta(context.Background(), out.OutputValueID)
	txt, _ := x.vals.Content(context.Background(), out.OutputValueID)
	if m.Label.Integrity != "untrusted" || string(txt) != "BACKEND_ERROR: boom" || !slices.Equal(m.Parents, []string{body}) {
		t.Fatalf("%+v %q", m, txt)
	}
	if got := x.q(`SELECT status || '/' || error_code FROM tool_calls WHERE id=$1`, out.ToolCallID); got != "failed/TOOL_ERROR" {
		t.Fatal(got)
	}
}

func TestExecuteFailsClosedWithoutMailbox(t *testing.T) {
	x := newExecEnv(t, 5*time.Second, false)
	out, _ := x.allowedCall()
	if out.Status != StatusFailed || out.Code != CodeExecutionFailed || x.n.Load() != 0 {
		t.Fatalf("%+v calls=%d", out, x.n.Load())
	}
	if got := x.q(`SELECT status || '/' || error_code FROM tool_calls WHERE id=$1`, out.ToolCallID); got != "failed/EXECUTION_FAILED" {
		t.Fatal(got)
	}
	if !strings.Contains(x.log.String(), "tool execution failed") && !strings.Contains(x.log.String(), "mailbox") {
		t.Log("log:", x.log.String())
	}
}

func TestExternalResultOnceThenConflict(t *testing.T) {
	x := newExecEnv(t, 5*time.Second, true)
	ctx := context.Background()
	out := x.pipe.Decide(ctx, Request{RunID: x.run, Step: 1, Tool: x.tool("send_email"), Args: mailArgs(lit("alice@acme.test"), lit("b")), Executor: "external"}, x.token)
	if out.Status != StatusAllowed || out.OutputValueID != "" || x.n.Load() != 0 {
		t.Fatalf("external call must not execute: %+v", out)
	}
	res, err := x.x.Result(ctx, out.ToolCallID, x.token, "done", false)
	if err != nil || res.Status != "succeeded" || res.OutputValueID == "" {
		t.Fatalf("%+v %v", res, err)
	}
	m, _ := x.vals.Meta(ctx, res.OutputValueID)
	if m.Label.Integrity != "untrusted" || !slices.Equal(m.Label.Readers, []string{x.user}) {
		t.Fatalf("%+v", m.Label)
	}
	var re *ResultError
	if _, err := x.x.Result(ctx, out.ToolCallID, x.token, "again", false); !errors.As(err, &re) || re.Status != 409 {
		t.Fatalf("second result: %v", err)
	}
	// A blocked call takes no result.
	blk := x.pipe.Decide(ctx, Request{RunID: x.run, Step: 2, Tool: x.tool("send_email"), Args: mailArgs(lit("x@evil.io"), lit("b")), Executor: "external"}, x.token)
	if blk.Status == StatusAllowed {
		t.Fatalf("setup: %+v", blk)
	}
	if blk.ToolCallID != "" {
		if _, err := x.x.Result(ctx, blk.ToolCallID, x.token, "x", false); !errors.As(err, &re) || re.Status != 409 {
			t.Fatalf("blocked result: %v", err)
		}
	}
	// A sandbox call takes no posted result, and a wrong token is refused.
	sb, _ := x.allowedCall()
	if _, err := x.x.Result(ctx, sb.ToolCallID, x.token, "x", false); !errors.As(err, &re) || re.Status != 409 {
		t.Fatalf("sandbox result: %v", err)
	}
	ext := x.pipe.Decide(ctx, Request{RunID: x.run, Step: 3, Tool: x.tool("send_email"), Args: mailArgs(lit("alice@acme.test"), lit("b")), Executor: "external"}, x.token)
	if _, err := x.x.Result(ctx, ext.ToolCallID, "garbage", "x", true); !errors.As(err, &re) || re.Status != 403 {
		t.Fatalf("bad token: %v", err)
	}
	res, err = x.x.Result(ctx, ext.ToolCallID, x.token, "oops", true)
	if err != nil || res.Status != "failed" {
		t.Fatalf("%+v %v", res, err)
	}
}

func TestMetricsAndSpans(t *testing.T) {
	x := newExecEnv(t, 5*time.Second, true)
	exp := tracetest.NewInMemoryExporter()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exp))
	x.pipe.Tracer, x.x.Tracer = tp.Tracer("t"), tp.Tracer("t")
	tid, _ := trace.TraceIDFromHex("4bf92f3577b34da6a3ce929d0e0e4736")
	sid, _ := trace.SpanIDFromHex("00f067aa0ba902b7")
	parent := trace.ContextWithRemoteSpanContext(context.Background(), trace.NewSpanContext(trace.SpanContextConfig{TraceID: tid, SpanID: sid, TraceFlags: trace.FlagsSampled, Remote: true}))
	out := x.pipe.Decide(parent, Request{RunID: x.run, Step: 1, Tool: x.tool("send_email"), Args: mailArgs(lit("alice@acme.test"), lit("b")), Executor: "sandbox"}, x.token)
	if out.Status != StatusAllowed {
		t.Fatalf("%+v", out)
	}
	wantBlocked(t, x.pipe.Decide(parent, Request{RunID: x.run, Step: 2, Tool: x.tool("send_email"), Args: mailArgs(lit("alice@acme.test"), lit(1)), Executor: "sandbox"}, x.token), CodeArgsInvalid)
	names := map[string]bool{}
	for _, s := range exp.GetSpans() {
		names[s.Name] = true
		if s.SpanContext.TraceID() != tid {
			t.Fatalf("span %s left the incoming trace", s.Name)
		}
	}
	if !names["policy.decision"] || !names["tool.execute"] {
		t.Fatalf("spans %v", names)
	}
	d := x.m.Decisions
	if testutil.ToFloat64(d.WithLabelValues("allow", "none")) != 1 || testutil.ToFloat64(d.WithLabelValues("deny", CodeArgsInvalid)) != 1 {
		t.Fatal("decision counters")
	}
	tc := x.m.ToolCalls
	if testutil.ToFloat64(tc.WithLabelValues(x.tool("send_email"), "decided")) != 1 ||
		testutil.ToFloat64(tc.WithLabelValues(x.tool("send_email"), "blocked")) != 1 ||
		testutil.ToFloat64(tc.WithLabelValues(x.tool("send_email"), "succeeded")) != 1 {
		t.Fatal("tool call counters")
	}
	if n, err := testutil.GatherAndCount(x.reg, "warden_decision_latency_seconds"); err != nil || n != 1 {
		t.Fatalf("latency %d %v", n, err)
	}
}
