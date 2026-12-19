package sandbox

import (
	"encoding/json"
	"net/http"

	"github.com/senaa07/warden/firewall/internal/auth"
	"github.com/senaa07/warden/firewall/internal/httpx"
)

// Caller is the only service allowed to use the manager API.
const Caller = "firewall"

// API serves the manager's HTTP interface.
type API struct {
	M *Manager
	// DebugExec mounts POST /v1/debug/exec (run a command inside a run's sandbox). It is for the
	// live sandbox suite only: main sets it from WARDEN_DEV_SANDBOX_PROBES=1, and when false the
	// route does not exist (404).
	DebugExec bool
}

// Register mounts the routes. Everything requires a service token from Caller.
func (a *API) Register(mux *http.ServeMux, authn func(http.Handler) http.Handler) {
	guard := func(h http.HandlerFunc) http.Handler { return authn(onlyFirewall(h)) }
	mux.Handle("POST /v1/sandboxes", guard(a.create))
	mux.Handle("POST /v1/sandboxes/touch", guard(a.touch))
	mux.Handle("DELETE /v1/runs/{run_id}", guard(a.deleteRun))
	mux.Handle("POST /v1/exec", guard(a.exec))
	mux.Handle("GET /readyz", guard(a.readyz))
	if a.DebugExec {
		mux.Handle("POST /v1/debug/exec", guard(a.debugExec))
	}
}

func onlyFirewall(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if auth.Caller(r.Context()) != Caller {
			httpx.WriteError(w, http.StatusUnauthorized, "UNAUTHENTICATED", "caller not allowed")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func writeErr(w http.ResponseWriter, e *Error) {
	httpx.WriteError(w, e.Status, e.Code, e.Msg)
}

func (a *API) create(w http.ResponseWriter, r *http.Request) {
	var body struct {
		RunID  string `json:"run_id"`
		Server string `json:"server"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	dec.DisallowUnknownFields() // requests never carry Docker flags
	if err := dec.Decode(&body); err != nil {
		httpx.WriteError(w, http.StatusBadRequest, CodeBadRequest, "body must be {run_id, server}")
		return
	}
	res, e := a.M.Create(r.Context(), body.RunID, body.Server)
	if e != nil {
		writeErr(w, e)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, res)
}

// touch records use of the run's sandbox for a server (the firewall sends it while a session is
// cached, so a busy sandbox is not reaped as idle). It never starts a sandbox.
func (a *API) touch(w http.ResponseWriter, r *http.Request) {
	var body struct {
		RunID  string `json:"run_id"`
		Server string `json:"server"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil {
		httpx.WriteError(w, http.StatusBadRequest, CodeBadRequest, "body must be {run_id, server}")
		return
	}
	if e := a.M.TouchRun(r.Context(), body.RunID, body.Server); e != nil {
		writeErr(w, e)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) deleteRun(w http.ResponseWriter, r *http.Request) {
	if e := a.M.DeleteRun(r.Context(), r.PathValue("run_id")); e != nil {
		writeErr(w, e)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) readyz(w http.ResponseWriter, r *http.Request) {
	rt, ok, e := a.M.Ready(r.Context())
	body := map[string]any{"runtime": rt, "runsc_available": ok, "debug_probes": a.DebugExec}
	if e != nil {
		body["code"] = e.Code
		httpx.WriteJSON(w, http.StatusServiceUnavailable, body)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, body)
}

func (a *API) exec(w http.ResponseWriter, r *http.Request) {
	var req ExecRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, MaxExecBody))
	dec.DisallowUnknownFields() // requests never carry Docker flags
	if err := dec.Decode(&req); err != nil {
		httpx.WriteError(w, http.StatusBadRequest, CodeBadRequest, "body must be {run_id, call_id, code, inputs[{name, b64}]} within the size limit")
		return
	}
	res, e := a.M.Exec(r.Context(), req)
	if e != nil {
		writeErr(w, e)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, res)
}
