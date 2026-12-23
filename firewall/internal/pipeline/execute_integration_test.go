//go:build integration

package pipeline

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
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
	"github.com/senaa07/warden/firewall/internal/capability"
	"github.com/senaa07/warden/firewall/internal/mcpclient"
	"github.com/senaa07/warden/firewall/internal/registry"
	"github.com/senaa07/warden/firewall/internal/sandboxclient"
	"github.com/senaa07/warden/firewall/internal/telemetry"
	"github.com/senaa07/warden/firewall/internal/values"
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
	ext  atomic.Bool // the registered executor of the test server is external
}

func newExecEnv(t *testing.T, timeout time.Duration, withEmail bool, editYAML ...func(string) string) *execEnv {
	t.Helper()
	o := envOpts{noExecSet: true}
	if len(editYAML) > 0 {
		o.editYAML = editYAML[0]
	}
	e := newEnv(t, o)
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
	e.pipe.ServerExecutor = func(string) string {
		if x.ext.Load() {
			return "external"
		}
		return "sandbox"
	}
	x.x.Log = e.pipe.Log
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

// hookExec runs before between S7 (the committed allow) and the execution.
type hookExec struct {
	inner  Executor
	before func()
}

func (h hookExec) Execute(ctx context.Context, c *Call, id int64) (Outcome, error) {
	h.before()
	return h.inner.Execute(ctx, c, id)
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
	// canaries made of characters the span cleaners keep: a leak cannot hide behind a stripped "@"
	deniedArgs := mailArgs(lit("leakcanary-7731@acme.test"), lit(1))
	deniedArgs["canary-name-4471"] = lit("leakcanary-9902")
	wantBlocked(t, x.pipe.Decide(parent, Request{RunID: x.run, Step: 2, Tool: x.tool("send_email"), Args: deniedArgs, Executor: "sandbox"}, x.token), CodeArgsInvalid)
	// a call that fails S1 (bad capability) must not put the claimed run's user on its span
	wantBlocked(t, x.pipe.Decide(parent, Request{RunID: x.run, Step: 3, Tool: x.tool("send_email"), Args: mailArgs(lit("a"), lit("b")), Executor: "sandbox"}, "bogus"), CodeCapabilityInvalid)
	names := map[string]bool{}
	for _, s := range exp.GetSpans() {
		names[s.Name] = true
		for _, kv := range s.Attributes {
			if kv.Key == "langfuse.observation.metadata.code" && kv.Value.Emit() == CodeCapabilityInvalid {
				for _, k2 := range s.Attributes {
					if k2.Key == "user.id" || k2.Key == "session.id" {
						t.Errorf("unauthenticated call attributed to a user: %s", k2.Key)
					}
				}
			}
		}
		if s.SpanContext.TraceID() != tid {
			t.Fatalf("span %s left the incoming trace", s.Name)
		}
	}
	if !names["policy.decision"] || !names["tool.execute"] {
		t.Fatalf("spans %v", names)
	}
	// the denied call is flagged ERROR with its code and the run's user, and no argument value or
	// recipient reaches any attribute of any span
	var flagged bool
	for _, s := range exp.GetSpans() {
		attrs := map[string]string{}
		for _, kv := range s.Attributes {
			attrs[string(kv.Key)] = kv.Value.Emit()
			for _, canary := range []string{"leakcanary-7731", "canary-name-4471", "leakcanary-9902"} {
				if strings.Contains(kv.Value.Emit(), canary) {
					t.Errorf("span %s attribute %s carries %s", s.Name, kv.Key, canary)
				}
			}
		}
		if s.Name == "policy.decision" && attrs["langfuse.observation.metadata.code"] == CodeArgsInvalid {
			flagged = true
			if !strings.HasPrefix(attrs["langfuse.observation.status_message"], CodeArgsInvalid+": ") ||
				attrs["langfuse.observation.metadata.code"] != CodeArgsInvalid || attrs["user.id"] == "" ||
				attrs["langfuse.observation.metadata.stage"] == "" || attrs["session.id"] != x.run {
				t.Errorf("denied span attributes %v", attrs)
			}
		}
	}
	if !flagged {
		t.Fatal("no policy.decision span was flagged ERROR")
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

// Execution after an allow: credentials and lineage, timeouts, tool errors, recovery and external results.
func TestExecuteLifecycle(t *testing.T) {
	t.Run("credential_label_and_lineage", func(t *testing.T) {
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
		if c["sub"] != userEmail || c["scope"] != x.tool("send_email") {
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
		if eff, err := x.vals.Effective(context.Background(), out.OutputValueID); err != nil || eff.Integrity != "untrusted" || values.Covers(eff.Readers, []string{x.user}) || values.Covers(eff.Readers, []string{"alice"}) /* [user] and [alice]: neither alone */ {
			t.Fatalf("effective %+v %v", eff, err)
		}
		if got := testutil.ToFloat64(x.m.ToolCalls.WithLabelValues(x.tool("send_email"), "succeeded")); got != 1 {
			t.Fatalf("succeeded=%v", got)
		}
		verifyChain(t, x.env)
	})
	t.Run("timeout_not_retried", func(t *testing.T) {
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
	})
	t.Run("tool_error_untrusted_value", func(t *testing.T) {
		x := newExecEnv(t, 5*time.Second, true)
		x.onSend = func(context.Context, *mcp.CallToolRequest, sendIn) (*mcp.CallToolResult, any, error) {
			return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: "BACKEND_ERROR: boom"}}}, nil, nil
		}
		out, body := x.allowedCall()
		if out.Status != StatusFailed || out.Code != "BACKEND_ERROR" || out.OutputValueID == "" {
			t.Fatalf("%+v", out)
		}
		m, _ := x.vals.Meta(context.Background(), out.OutputValueID)
		txt, _ := x.vals.Content(context.Background(), out.OutputValueID)
		if m.Label.Integrity != "untrusted" || string(txt) != "BACKEND_ERROR: boom" || !slices.Equal(m.Parents, []string{body}) {
			t.Fatalf("%+v %q", m, txt)
		}
		if got := x.q(`SELECT status || '/' || error_code FROM tool_calls WHERE id=$1`, out.ToolCallID); got != "failed/BACKEND_ERROR" {
			t.Fatal(got)
		}
	})
	t.Run("fails_closed_without_mailbox", func(t *testing.T) {
		x := newExecEnv(t, 5*time.Second, false)
		out, _ := x.allowedCall()
		if out.Status != StatusFailed || out.Code != CodeNotStarted || x.n.Load() != 0 {
			t.Fatalf("%+v calls=%d", out, x.n.Load())
		}
		if got := x.q(`SELECT status || '/' || error_code FROM tool_calls WHERE id=$1`, out.ToolCallID); got != "failed/EXECUTION_NOT_STARTED" {
			t.Fatal(got)
		}
		if !strings.Contains(x.log.String(), "empty email") {
			t.Fatalf("cause not logged: %s", x.log.String())
		}
	})
	// A client that disconnects mid-call does not cancel the tool call: the timeout governs and the
	// outcome is recorded.
	t.Run("client_cancellation", func(t *testing.T) {
		x := newExecEnv(t, 5*time.Second, true)
		started := make(chan struct{})
		x.onSend = func(ctx context.Context, _ *mcp.CallToolRequest, _ sendIn) (*mcp.CallToolResult, any, error) {
			close(started)
			select {
			case <-ctx.Done():
				return nil, nil, ctx.Err()
			case <-time.After(300 * time.Millisecond):
			}
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "finished"}}}, nil, nil
		}
		ctx, cancel := context.WithCancel(context.Background())
		go func() { <-started; cancel() }()
		body := x.val("team notes", "text", internalAlice)
		out := x.pipe.Decide(ctx, Request{RunID: x.run, Step: 1, Tool: x.tool("send_email"), Args: mailArgs(lit("alice@acme.test"), ref(body))}, x.token)
		if out.Status != StatusAllowed || out.OutputValueID == "" {
			t.Fatalf("%+v", out)
		}
		if got := x.q(`SELECT status FROM tool_calls WHERE id=$1`, out.ToolCallID); got != "succeeded" {
			t.Fatal(got)
		}
	})
	// A call that is no longer decided (the sweep failed it) reports CALL_NOT_EXECUTABLE, not RUN_HALTED,
	// and the tool is not called.
	t.Run("swept_call_not_executable", func(t *testing.T) {
		x := newExecEnv(t, 5*time.Second, true)
		x.pipe.Exec = hookExec{inner: x.x, before: func() {
			x.q(`UPDATE tool_calls SET status='failed', error_code='EXTERNAL_RESULT_TIMEOUT' WHERE run_id=$1 RETURNING id`, x.run)
		}}
		out, _ := x.allowedCall()
		if out.Status != StatusFailed || out.Code != CodeNotExecutable || x.n.Load() != 0 {
			t.Fatalf("%+v calls=%d", out, x.n.Load())
		}
		if got := x.q(`SELECT error_code FROM tool_calls WHERE id=$1`, out.ToolCallID); got != "EXTERNAL_RESULT_TIMEOUT" {
			t.Fatalf("the sweep's code was overwritten: %s", got)
		}
	})
	t.Run("startup_recovery_and_external_expiry", func(t *testing.T) {
		x := newExecEnv(t, 100*time.Millisecond, true)
		ctx := context.Background()
		// executing (crashed mid-call), decided sandbox (never started), decided external (no result yet).
		exec1, _ := x.allowedCall()
		x.q(`UPDATE tool_calls SET status='executing', error_code=NULL, output_value_id=NULL WHERE id=$1 RETURNING id`, exec1.ToolCallID)
		x.n.Store(0)
		x.ext.Store(true)
		ext := x.pipe.Decide(ctx, Request{RunID: x.run, Step: 2, Tool: x.tool("send_email"), Args: mailArgs(lit("alice@acme.test"), lit("b"))}, x.token)
		if ext.Status != StatusAllowed {
			t.Fatalf("%+v", ext)
		}
		// Not yet old enough: the sweep leaves it.
		if n, err := x.x.ExpireExternal(ctx); err != nil || n != 0 {
			t.Fatalf("early expiry n=%d %v", n, err)
		}
		n, err := x.x.RecoverInterrupted(ctx)
		if err != nil || n != 1 {
			t.Fatalf("recover n=%d %v", n, err)
		}
		if got := x.q(`SELECT status || '/' || error_code FROM tool_calls WHERE id=$1`, exec1.ToolCallID); got != "failed/EXECUTION_INTERRUPTED" {
			t.Fatal(got)
		}
		if got := x.q(`SELECT status FROM runs WHERE id=$1`, x.run); got != "running" {
			t.Fatalf("run %s: recovery must not halt it", got)
		}
		if x.q(`SELECT count(*)::text FROM security_events WHERE run_id=$1 AND kind='execution_interrupted'`, x.run) != "1" {
			t.Fatal("no security event")
		}
		if x.q(`SELECT status FROM tool_calls WHERE id=$1`, ext.ToolCallID) != "decided" {
			t.Fatal("startup recovery touched a decided external call")
		}
		time.Sleep(250 * time.Millisecond) // 2 x timeout
		if n, err := x.x.ExpireExternal(ctx); err != nil || n != 1 {
			t.Fatalf("expiry n=%d %v", n, err)
		}
		if got := x.q(`SELECT status || '/' || error_code FROM tool_calls WHERE id=$1`, ext.ToolCallID); got != "failed/EXTERNAL_RESULT_TIMEOUT" {
			t.Fatal(got)
		}
		var re *ResultError
		if _, err := x.x.Result(ctx, ext.ToolCallID, x.token, "late", false); !errors.As(err, &re) || re.Status != 409 {
			t.Fatalf("late result: %v", err)
		}
		if got := x.q(`SELECT count(*)::text FROM policy_decisions WHERE run_id=$1 AND stage='S9'`, x.run); got != "2" {
			t.Fatalf("audit rows %s", got)
		}
		verifyChain(t, x.env)
	})
	t.Run("external_result_once", func(t *testing.T) {
		x := newExecEnv(t, 5*time.Second, true)
		ctx := context.Background()
		x.ext.Store(true)
		extReq := func(step int, to string, body ArgSpec) Request {
			return Request{RunID: x.run, Step: step, Tool: x.tool("send_email"), Args: mailArgs(lit(to), body), Executor: "external"}
		}
		out := x.pipe.Decide(ctx, extReq(101, "alice@acme.test", lit("b")), x.token)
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
		// A blocked call has a tool_calls row (denies carry no tool_call_id in the response) and takes no result.
		secret := x.val("salary table", "text", confExec)
		blk := x.pipe.Decide(ctx, extReq(102, "x@evil.io", ref(secret)), x.token)
		if blk.Status != StatusBlocked {
			t.Fatalf("setup: %+v", blk)
		}
		blockedID := x.q(`SELECT id FROM tool_calls WHERE run_id=$1 AND step_index=102`, x.run)
		if st := x.q(`SELECT status FROM tool_calls WHERE id=$1`, blockedID); st != "blocked" {
			t.Fatalf("status %s", st)
		}
		if _, err := x.x.Result(ctx, blockedID, x.token, "x", false); !errors.As(err, &re) || re.Status != 409 {
			t.Fatalf("blocked result: %v", err)
		}
		// A wrong token is refused; an error result is stored as failed.
		ext := x.pipe.Decide(ctx, extReq(103, "alice@acme.test", lit("b")), x.token)
		if _, err := x.x.Result(ctx, ext.ToolCallID, "garbage", "x", true); !errors.As(err, &re) || re.Status != 403 {
			t.Fatalf("bad token: %v", err)
		}
		res, err = x.x.Result(ctx, ext.ToolCallID, x.token, "oops", true)
		if err != nil || res.Status != "failed" || res.Code != CodeToolError {
			t.Fatalf("%+v %v", res, err)
		}
		// A sandbox-registered tool takes no posted result.
		x.ext.Store(false)
		sb, _ := x.allowedCall()
		if _, err := x.x.Result(ctx, sb.ToolCallID, x.token, "x", false); !errors.As(err, &re) || re.Status != 409 {
			t.Fatalf("sandbox result: %v", err)
		}
	})
	// The executor is a property of the registered server: a caller can repeat it or omit it, never
	// pick another one.
	t.Run("caller_cannot_choose_executor", func(t *testing.T) {
		x := newExecEnv(t, 5*time.Second, true)
		req := Request{RunID: x.run, Step: 1, Tool: x.tool("send_email"), Args: mailArgs(lit("alice@acme.test"), lit("b")), Executor: "external"}
		wantBlocked(t, x.pipe.Decide(context.Background(), req, x.token), CodeArgsInvalid)
		if x.n.Load() != 0 {
			t.Fatal("tool called")
		}
		req.Executor = ""
		if out := x.pipe.Decide(context.Background(), req, x.token); out.Status != StatusAllowed || out.OutputValueID == "" {
			t.Fatalf("omitted executor must use the registered one: %+v", out)
		}
		x.ext.Store(true)
		req.Step, req.Executor = 2, "sandbox"
		wantBlocked(t, x.pipe.Decide(context.Background(), req, x.token), CodeArgsInvalid)
		if x.q(`SELECT executor FROM tool_calls WHERE run_id=$1 AND step_index=1`, x.run) != "sandbox" {
			t.Fatal("stored executor is not the registered one")
		}
	})
}

// Halt or revoke between decision and execution stops the call; ended runs and sandbox failures never execute.
func TestExecuteHaltAndSandboxFailures(t *testing.T) {
	t.Run("halt_or_revoke_between_decision_and_execution", func(t *testing.T) {
		cases := map[string]struct {
			do   func(x *execEnv)
			code string
		}{
			"run halted": {func(x *execEnv) {
				x.q(`UPDATE runs SET status='halted' WHERE id=$1 RETURNING id`, x.run)
			}, CodeRunHalted},
			"jti revoked": {func(x *execEnv) {
				cl, err := x.caps.Check(context.Background(), x.token, x.run)
				if err == nil {
					err = x.caps.Revoke(context.Background(), []capability.Revoked{{JTI: cl.ID, ExpiresAt: cl.ExpiresAt.Time}})
				}
				if err != nil {
					x.t.Fatal(err)
				}
			}, "CAPABILITY_REVOKED"},
			"agent kill switch": {func(x *execEnv) {
				agent := x.q(`SELECT agent_id FROM runs WHERE id=$1`, x.run)
				if err := x.caps.RevokeAgentKey(context.Background(), agent); err != nil {
					x.t.Fatal(err)
				}
				x.t.Cleanup(func() { x.caps.Redis.SRem(context.Background(), capability.RevokedAgents, agent) })
			}, "CAPABILITY_REVOKED"},
		}
		for name, tc := range cases {
			t.Run(name, func(t *testing.T) {
				x := newExecEnv(t, 5*time.Second, true)
				x.pipe.Exec = hookExec{inner: x.x, before: func() { tc.do(x) }}
				out, _ := x.allowedCall()
				if out.Status != StatusFailed || out.Code != tc.code || x.n.Load() != 0 {
					t.Fatalf("%+v calls=%d", out, x.n.Load())
				}
				if got := x.q(`SELECT status || '/' || error_code FROM tool_calls WHERE id=$1`, out.ToolCallID); got != "failed/"+tc.code {
					t.Fatal(got)
				}
			})
		}
	})
	t.Run("closed_run_session_not_reopened", func(t *testing.T) {
		x := newExecEnv(t, 5*time.Second, true)
		x.mgr.CloseRun(x.run)
		if _, err := x.mgr.Get(context.Background(), x.run, x.name); !errors.Is(err, mcpclient.ErrRunClosed) {
			t.Fatalf("closed run reconnected: %v", err)
		}
	})
	// A token of an ended run is refused even when no Redis revocation exists for it (for example one
	// written under an older key scheme before a deploy), and the refusal spends no call budget.
	t.Run("ended_run_token_refused", func(t *testing.T) {
		x := newExecEnv(t, 5*time.Second, true)
		x.q(`UPDATE runs SET ended_at = now() WHERE id=$1 RETURNING id`, x.run)
		out, _ := x.allowedCall()
		if out.Status != StatusBlocked || out.Code != "CAPABILITY_REVOKED" || x.n.Load() != 0 {
			t.Fatalf("%+v calls=%d", out, x.n.Load())
		}
		if n := x.caps.Redis.Get(context.Background(), "warden:run:"+x.run+":calls").Val(); n != "" {
			t.Fatalf("a refused call spent budget: %s", n)
		}
	})
	t.Run("halt_releases_sandboxes", func(t *testing.T) {
		x := newExecEnv(t, 5*time.Second, true)
		var mu sync.Mutex
		var deleted []string
		fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			deleted = append(deleted, r.Method+" "+r.URL.Path)
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		}))
		defer fake.Close()
		c := &sandboxclient.Client{BaseURL: fake.URL, Mint: func() (string, error) { return "t", nil }}
		x.mgr.SetReleaser(c.ReleaseRun)
		x.pipe.halt(context.Background(), x.run)
		want := "DELETE /v1/runs/" + x.run
		for range 200 {
			mu.Lock()
			got := slices.Clone(deleted)
			mu.Unlock()
			if slices.Contains(got, want) {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("no %q seen", want)
	})
	t.Run("sandbox_unavailable_at_execute", func(t *testing.T) {
		x := newExecEnv(t, 5*time.Second, true)
		x.x.Callers = func(context.Context, string, string) (ToolCaller, error) {
			return nil, fmt.Errorf("open: %w", sandboxclient.ErrUnavailable)
		}
		out, _ := x.allowedCall()
		if out.Status != StatusFailed || out.Code != CodeSandboxUnavailable || x.n.Load() != 0 {
			t.Fatalf("%+v calls=%d", out, x.n.Load())
		}
		if got := x.q(`SELECT status || '/' || error_code FROM tool_calls WHERE id=$1`, out.ToolCallID); got != "failed/SANDBOX_UNAVAILABLE" {
			t.Fatal(got)
		}
		if st := x.runState(); st != "running/0" {
			t.Fatalf("infrastructure outcome counted: %s", st)
		}
	})
	t.Run("sandbox_unavailable_at_session", func(t *testing.T) {
		e := newEnv(t, envOpts{})
		e.pipe.Sessions = func(context.Context, string, string) (registry.Lister, error) {
			return nil, fmt.Errorf("open: %w", sandboxclient.ErrUnavailable)
		}
		for range 4 {
			wantBlocked(t, e.call("fetch", fetchOK), "SANDBOX_UNAVAILABLE")
		}
		if st := e.runState(); st != "running/0" {
			t.Fatalf("session failure counted: %s", st)
		}
	})
}
