//go:build integration

package pipeline

import (
	"context"
	"strings"
	"testing"
)

// BenchmarkPipelineDecide measures the whole allowed path S1-S7 (Redis verify, live re-list over
// an in-process MCP session, schema check, labels, OPA, write-ahead transaction) against the
// compose Postgres and Redis. Tool execution is not included (Task 6).
func BenchmarkPipelineDecide(b *testing.B) {
	e := newEnv(b, envOpts{maxCalls: 1 << 30})
	body := e.val("team notes", "text", internalAlice)
	req := Request{RunID: e.run, Step: 1, Tool: e.tool("send_email"), Executor: "sandbox",
		Args: mailArgs(lit("alice@acme.test"), ref(body))}
	ctx := context.Background()
	if out := e.pipe.Decide(ctx, req, e.token); out.Status != StatusAllowed {
		b.Fatalf("%+v", out)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if out := e.pipe.Decide(ctx, req, e.token); out.Status != StatusAllowed {
			b.Fatalf("%+v", out)
		}
	}
}

// BenchmarkPipelineDecideURL is the url-sink path: it adds the embedded-value scan over the run's
// non-public values (cached per run, so the steady state does not decrypt them again).
func BenchmarkPipelineDecideURL(b *testing.B) {
	e := newEnv(b, envOpts{maxCalls: 1 << 30})
	for i := 0; i < 20; i++ {
		e.val(strings.Repeat("confidential document body ", 40)+string(rune('a'+i)), "text", confExec)
	}
	req := Request{RunID: e.run, Step: 1, Tool: e.tool("fetch"), Executor: "sandbox", Args: fetchOK}
	ctx := context.Background()
	if out := e.pipe.Decide(ctx, req, e.token); out.Status != StatusAllowed {
		b.Fatalf("%+v", out)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if out := e.pipe.Decide(ctx, req, e.token); out.Status != StatusAllowed {
			b.Fatalf("%+v", out)
		}
	}
}
