package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/senaa07/warden/firewall/internal/httpx"
)

// Limits of the dev-only debug exec route.
const (
	debugStreamCap = 64 << 10
	debugTimeout   = 30 * time.Second
	maxDebugArgv   = 32
	maxDebugArg    = 16 << 10
	maxDebugBody   = 64 << 10
)

// DebugExecResult is the answer of the dev-only exec-in-sandbox route.
type DebugExecResult struct {
	ExitCode int    `json:"exit_code"`
	Stdout   string `json:"stdout"`
	Stderr   string `json:"stderr"`
}

// DebugExec runs argv as the tool user inside the run's sandbox for server, starting the sandbox
// first if the run has none. It exists only for the live sandbox suite (WARDEN_DEV_SANDBOX_PROBES=1,
// see API.DebugExec); the argv is test input, never planner or tool data.
func (m *Manager) DebugExec(ctx context.Context, run, server string, argv []string) (*DebugExecResult, *Error) {
	if len(argv) == 0 || len(argv) > maxDebugArgv {
		return nil, newErr(400, CodeBadRequest, "argv must hold 1 to %d strings", maxDebugArgv)
	}
	for _, a := range argv {
		if len(a) > maxDebugArg {
			return nil, newErr(400, CodeBadRequest, "argv element larger than %d bytes", maxDebugArg)
		}
	}
	if _, e := m.Create(ctx, run, server); e != nil { // get-or-create, and Touch
		return nil, e
	}
	row, err := m.Store.Open(ctx, run, server)
	if err != nil {
		return nil, newErr(503, CodeDockerUnavailable, "database: %v", err)
	}
	if row == nil {
		return nil, newErr(404, CodeUnknownServer, "no open sandbox for run %q and server %q", run, server)
	}
	ctx, cancel := context.WithTimeout(ctx, debugTimeout)
	defer cancel()
	out, errOut, code, err := m.Docker.ExecIn(ctx, row.ContainerID, ToolUser, argv, debugStreamCap)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return nil, newErr(504, CodeDockerUnavailable, "exec timed out after %s", debugTimeout)
		}
		return nil, dockerErr(err)
	}
	return &DebugExecResult{ExitCode: code, Stdout: string(out), Stderr: string(errOut)}, nil
}

func (a *API) debugExec(w http.ResponseWriter, r *http.Request) {
	var req struct {
		RunID  string   `json:"run_id"`
		Server string   `json:"server"`
		Argv   []string `json:"argv"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxDebugBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		httpx.WriteError(w, http.StatusBadRequest, CodeBadRequest, "body must be {run_id, server, argv}")
		return
	}
	res, e := a.M.DebugExec(r.Context(), req.RunID, req.Server, req.Argv)
	if e != nil {
		writeErr(w, e)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, res)
}
