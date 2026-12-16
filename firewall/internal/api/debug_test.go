package api

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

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

func passAuth(h http.Handler) http.Handler { return h }

func probeStatus(mux *http.ServeMux, body string) int {
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/debug/sandbox-probe", bytes.NewBufferString(body)))
	return rec.Code
}

func TestSandboxProbeAbsentUnlessRegistered(t *testing.T) {
	mux := http.NewServeMux() // main registers the probe only with WARDEN_DEV_SANDBOX_PROBES=1
	if got := probeStatus(mux, `{"run_id":"r","server":"mail","argv":["id"]}`); got != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", got)
	}
}

func TestSandboxProbeBodies(t *testing.T) {
	f := &fakeProbe{}
	mux := http.NewServeMux()
	(&SandboxProbe{Client: f}).Register(mux, passAuth)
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
}
