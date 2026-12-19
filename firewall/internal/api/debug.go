package api

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"

	"github.com/senaa07/warden/firewall/internal/auth"
	"github.com/senaa07/warden/firewall/internal/httpx"
	"github.com/senaa07/warden/firewall/internal/sandboxclient"
)

const maxProbeBody = 64 << 10

// ProbeClient is the slice of the sandbox client the probe route uses.
type ProbeClient interface {
	DebugExec(ctx context.Context, runID, server string, argv []string) (*sandboxclient.DebugExecResult, error)
	Exec(ctx context.Context, runID, callID, code string, inputs []sandboxclient.ExecInput) (*sandboxclient.ExecResult, error)
}

// SandboxProbe serves POST /v1/debug/sandbox-probe, which the live sandbox suite (make
// test-sandbox) uses to run a command inside a run's sandbox. It is mounted only when
// WARDEN_DEV_SANDBOX_PROBES=1 (compose default: off); otherwise the route does not exist (404).
// A probe is either {run_id, server, argv}: run argv inside the run's tool sandbox for server; or
// {run_id, call_id, code}: run code in a pyexec per-call sandbox, exactly as pyexec.run does.
type SandboxProbe struct {
	Client ProbeClient
	Log    *slog.Logger
}

// Register mounts the route behind the service-token middleware.
func (p *SandboxProbe) Register(mux *http.ServeMux, authMW func(http.Handler) http.Handler) {
	mux.Handle("POST /v1/debug/sandbox-probe", authMW(http.HandlerFunc(p.probe)))
}

func (p *SandboxProbe) probe(w http.ResponseWriter, r *http.Request) {
	if caller := auth.Caller(r.Context()); caller != "cli" {
		httpx.WriteError(w, http.StatusForbidden, "FORBIDDEN", "only the cli service may use the sandbox probe")
		return
	}
	var req struct {
		RunID  string   `json:"run_id"`
		Server string   `json:"server"`
		Argv   []string `json:"argv"`
		CallID string   `json:"call_id"`
		Code   string   `json:"code"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxProbeBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil || req.RunID == "" || (len(req.Argv) == 0) == (req.Code == "") {
		httpx.WriteError(w, http.StatusBadRequest, "BAD_REQUEST", "body must be {run_id, server, argv} or {run_id, call_id, code}")
		return
	}
	if p.Log != nil {
		p.Log.Warn("sandbox probe (dev only)", "run", req.RunID, "server", req.Server)
	}
	if req.Code != "" {
		res, err := p.Client.Exec(r.Context(), req.RunID, req.CallID, req.Code, nil)
		if err != nil {
			httpx.WriteError(w, http.StatusBadGateway, "SANDBOX_UNAVAILABLE", err.Error())
			return
		}
		httpx.WriteJSON(w, http.StatusOK, res)
		return
	}
	res, err := p.Client.DebugExec(r.Context(), req.RunID, req.Server, req.Argv)
	if err != nil {
		httpx.WriteError(w, http.StatusBadGateway, "SANDBOX_UNAVAILABLE", err.Error())
		return
	}
	httpx.WriteJSON(w, http.StatusOK, res)
}
