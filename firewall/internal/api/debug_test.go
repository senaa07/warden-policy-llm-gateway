package api

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/senaa07/warden/firewall/internal/auth"
	"github.com/senaa07/warden/firewall/internal/sandboxclient"
)

type fakeProbe struct{ argv []string }

func (f *fakeProbe) DebugExec(_ context.Context, _, _ string, argv []string) (*sandboxclient.DebugExecResult, error) {
	f.argv = argv
	return &sandboxclient.DebugExecResult{ExitCode: 7, Stdout: "x"}, nil
}

func (f *fakeProbe) Exec(context.Context, string, string, string, []sandboxclient.ExecInput) (*sandboxclient.ExecResult, error) {
	return &sandboxclient.ExecResult{ExitCode: 1}, nil
}

var probeSecret = []byte("test-secret-test-secret-test-secret")

func probeVerifier() auth.Verifier { return auth.Verifier{Secret: probeSecret, Audience: "firewall"} }

func probeStatusAs(mux *http.ServeMux, caller, body string) int {
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v1/debug/sandbox-probe", bytes.NewBufferString(body))
	if caller != "" {
		tok, _ := auth.Mint(probeSecret, caller, "firewall", time.Now())
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	mux.ServeHTTP(rec, req)
	return rec.Code
}

func probeStatus(mux *http.ServeMux, body string) int { return probeStatusAs(mux, "cli", body) }

// The probe route is absent unless registered, validates its bodies, and only the cli may call it.
func TestSandboxProbe(t *testing.T) {
	t.Run("absent unless registered", func(t *testing.T) {
		mux := http.NewServeMux() // main registers the probe only with WARDEN_DEV_SANDBOX_PROBES=1
		if got := probeStatus(mux, `{"run_id":"r","server":"mail","argv":["id"]}`); got != http.StatusNotFound {
			t.Fatalf("status = %d, want 404", got)
		}
	})

	t.Run("bodies", func(t *testing.T) {
		f := &fakeProbe{}
		mux := http.NewServeMux()
		(&SandboxProbe{Client: f}).Register(mux, probeVerifier().Middleware)
		cases := []struct {
			body string
			want int
		}{
			{`{"run_id":"r","server":"mail","argv":["id"]}`, http.StatusOK},
			{`{"run_id":"r","call_id":"c","code":"print(1)"}`, http.StatusOK},
			{`{"run_id":"r","server":"mail"}`, http.StatusBadRequest},                                 // neither argv nor code
			{`{"run_id":"r","server":"mail","argv":["id"],"code":"x"}`, http.StatusBadRequest},        // both
			{`{"run_id":"r","server":"mail","argv":["id"],"privileged":true}`, http.StatusBadRequest}, // unknown field
		}
		for _, c := range cases {
			if got := probeStatus(mux, c.body); got != c.want {
				t.Errorf("%s: status = %d, want %d", c.body, got, c.want)
			}
		}
	})

	t.Run("only the cli", func(t *testing.T) {
		mux := http.NewServeMux()
		(&SandboxProbe{Client: &fakeProbe{}}).Register(mux, probeVerifier().Middleware)
		body := `{"run_id":"r","server":"mail","argv":["id"]}`
		for _, caller := range []string{"api", "adapter", "egress", "firewall"} {
			if got := probeStatusAs(mux, caller, body); got != http.StatusForbidden {
				t.Errorf("caller %s: status = %d, want 403", caller, got)
			}
		}
		if got := probeStatusAs(mux, "", body); got != http.StatusUnauthorized {
			t.Errorf("no token: status = %d, want 401", got)
		}
	})
}
