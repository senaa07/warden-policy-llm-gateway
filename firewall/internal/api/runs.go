package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/senaa07/warden/firewall/internal/auth"
	"github.com/senaa07/warden/firewall/internal/capability"
	"github.com/senaa07/warden/firewall/internal/httpx"
	"github.com/senaa07/warden/firewall/internal/pipeline"
	"github.com/senaa07/warden/firewall/internal/telemetry"
)

const maxStartBody = 64 << 10 // the query must stay under values.InlineMax

// RunsAPI serves run start/end and the kill switch.
type RunsAPI struct {
	Admin *ToolsAdmin // reused for the admin-role check
	Runs  *capability.Runs
	// Steps answers "what became of the call for this step" (the pipeline).
	Steps StepOutcomes
	Log   *slog.Logger
}

// StepOutcomes is pipeline.Pipeline.StepOutcome.
type StepOutcomes interface {
	StepOutcome(ctx context.Context, runID string, step int) (pipeline.StepResult, error)
}

// Register mounts the routes on mux, wrapped by auth (service-token middleware).
func (a *RunsAPI) Register(mux *http.ServeMux, auth func(http.Handler) http.Handler) {
	mux.Handle("POST /v1/runs/{run_id}/start", auth(http.HandlerFunc(a.start)))
	mux.Handle("POST /v1/runs/{run_id}/reissue", auth(http.HandlerFunc(a.reissue)))
	mux.Handle("GET /v1/runs/{run_id}/steps/{step}/outcome", auth(http.HandlerFunc(a.stepOutcome)))
	mux.Handle("POST /v1/runs/{run_id}/end", auth(http.HandlerFunc(a.end)))
	mux.Handle("POST /admin/agents/{id}/revoke", auth(http.HandlerFunc(a.revoke)))
	mux.Handle("POST /admin/agents/{id}/restore", auth(http.HandlerFunc(a.restore)))
}

func (a *RunsAPI) logger() *slog.Logger {
	if a.Log != nil {
		return a.Log
	}
	return slog.Default()
}

type startRequest struct {
	AgentID string `json:"agent_id"`
	UserID  string `json:"user_id"`
	Query   string `json:"query"`
}

func (a *RunsAPI) requireAPI(w http.ResponseWriter, r *http.Request) bool {
	if caller := auth.Caller(r.Context()); caller != "api" {
		a.logger().Warn("run route denied", "caller", caller, "path", r.URL.Path)
		httpx.WriteError(w, http.StatusForbidden, "FORBIDDEN", "only the api service may start or end runs")
		return false
	}
	return true
}

// fail maps a lifecycle error to an HTTP response. Unknown errors are 503 AUDIT_UNAVAILABLE
// (every other failure here is a Postgres one) and never reveal internals.
func (a *RunsAPI) fail(w http.ResponseWriter, op string, err error) {
	switch {
	case errors.Is(err, capability.ErrRunNotFound):
		httpx.WriteError(w, http.StatusNotFound, "RUN_NOT_FOUND", "run not found")
	case errors.Is(err, capability.ErrAgentNotFound):
		httpx.WriteError(w, http.StatusNotFound, "AGENT_NOT_FOUND", "agent not found")
	case errors.Is(err, capability.ErrRunMismatch):
		httpx.WriteError(w, http.StatusConflict, "RUN_MISMATCH", "run does not belong to this agent and user")
	case errors.Is(err, capability.ErrAgentSuspended):
		httpx.WriteError(w, http.StatusForbidden, "AGENT_SUSPENDED", "agent is suspended")
	case errors.Is(err, capability.ErrRunNotRunning):
		httpx.WriteError(w, http.StatusConflict, "RUN_NOT_RUNNING", "run is not running")
	case errors.Is(err, capability.ErrApprovalExpired):
		httpx.WriteError(w, http.StatusConflict, "APPROVAL_EXPIRED", "the run's approval has expired")
	case errors.Is(err, capability.ErrRunKilled):
		httpx.WriteError(w, http.StatusConflict, "RUN_KILLED", "the agent's kill switch fired after this run started")
	case errors.Is(err, capability.ErrRunEnded):
		httpx.WriteError(w, http.StatusConflict, "RUN_ENDED", "run has ended")
	case errors.Is(err, capability.ErrAlreadyStarted):
		httpx.WriteError(w, http.StatusConflict, "RUN_ALREADY_STARTED", "run already started")
	case errors.Is(err, capability.ErrBundleChanged):
		httpx.WriteError(w, http.StatusConflict, "BUNDLE_CHANGED", "the agent's active policy bundle changed since this run was created; create a new run")
	case errors.Is(err, capability.ErrRedis):
		a.logger().Error("run lifecycle redis failure", "op", op, "err", err)
		httpx.WriteError(w, http.StatusServiceUnavailable, "STATE_UNAVAILABLE", "revocation state unavailable; retry")
	case errors.Is(err, capability.ErrNoPolicy):
		a.logger().Error("run start: bundle unusable", "err", err)
		httpx.WriteError(w, http.StatusConflict, "NO_POLICY_BUNDLE", "run's policy bundle defines no tools or limits")
	case errors.Is(err, capability.ErrInvalidArgument):
		httpx.WriteError(w, http.StatusBadRequest, "BAD_REQUEST", "agent_id, user_id and query are required")
	default:
		a.logger().Error("run lifecycle failure", "op", op, "err", err)
		httpx.WriteError(w, http.StatusServiceUnavailable, "AUDIT_UNAVAILABLE", "state store unavailable")
	}
}

func (a *RunsAPI) start(w http.ResponseWriter, r *http.Request) {
	if !a.requireAPI(w, r) {
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxStartBody))
	if err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			httpx.WriteError(w, http.StatusRequestEntityTooLarge, "BODY_TOO_LARGE", "request body too large")
			return
		}
		httpx.WriteError(w, http.StatusBadRequest, "BAD_REQUEST", "request body unreadable")
		return
	}
	var req startRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		httpx.WriteError(w, http.StatusBadRequest, "BAD_REQUEST", "body must be {agent_id, user_id, query}")
		return
	}
	telemetry.SetRun(r.Context(), req.UserID, r.PathValue("run_id")) // the api (authenticated) names the run's user
	res, err := a.Runs.Start(r.Context(), r.PathValue("run_id"), req.AgentID, req.UserID, req.Query)
	if err != nil {
		a.fail(w, "start", err)
		return
	}
	httpx.WriteJSON(w, http.StatusCreated, res)
}

type reissueRequest struct {
	AgentID string `json:"agent_id"`
	UserID  string `json:"user_id"`
}

// reissue gives an open, started run a new capability (the api lost the old one in a restart).
func (a *RunsAPI) reissue(w http.ResponseWriter, r *http.Request) {
	if !a.requireAPI(w, r) {
		return
	}
	var req reissueRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxStartBody)).Decode(&req); err != nil {
		httpx.WriteError(w, http.StatusBadRequest, "BAD_REQUEST", "body must be {agent_id, user_id}")
		return
	}
	tok, err := a.Runs.Reissue(r.Context(), r.PathValue("run_id"), req.AgentID, req.UserID)
	if err != nil {
		a.fail(w, "reissue", err)
		return
	}
	a.logger().Warn("capability reissued", "run_id", r.PathValue("run_id"))
	httpx.WriteJSON(w, http.StatusOK, map[string]string{"capability": tok})
}

// stepOutcome tells the api what became of the call it made for a step (see pipeline.StepOutcome).
func (a *RunsAPI) stepOutcome(w http.ResponseWriter, r *http.Request) {
	if !a.requireAPI(w, r) {
		return
	}
	step, err := strconv.Atoi(r.PathValue("step"))
	if err != nil || step < 0 {
		httpx.WriteError(w, http.StatusBadRequest, "BAD_REQUEST", "step must be a non-negative integer")
		return
	}
	if a.Steps == nil {
		httpx.WriteError(w, http.StatusServiceUnavailable, "AUDIT_UNAVAILABLE", "step outcomes are not available")
		return
	}
	res, err := a.Steps.StepOutcome(r.Context(), r.PathValue("run_id"), step)
	switch {
	case errors.Is(err, pipeline.ErrStepRunNotFound):
		httpx.WriteError(w, http.StatusNotFound, "RUN_NOT_FOUND", "run not found")
	case err != nil:
		a.fail(w, "step outcome", err)
	default:
		httpx.WriteJSON(w, http.StatusOK, res)
	}
}

func (a *RunsAPI) end(w http.ResponseWriter, r *http.Request) {
	if !a.requireAPI(w, r) {
		return
	}
	if err := a.Runs.End(r.Context(), r.PathValue("run_id")); err != nil {
		a.fail(w, "end", err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]string{"status": "ended"})
}

func (a *RunsAPI) revoke(w http.ResponseWriter, r *http.Request) {
	if caller := auth.Caller(r.Context()); caller != "cli" && caller != "api" {
		a.logger().Warn("kill switch denied", "caller", caller)
		httpx.WriteError(w, http.StatusForbidden, "FORBIDDEN", "only the cli or api service may use the kill switch")
		return
	}
	principal := a.Admin.requireAdmin(w, r)
	if principal == "" {
		return
	}
	// The body is optional ({reason}): the cli sends none.
	var req restoreRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxStartBody)).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		httpx.WriteError(w, http.StatusBadRequest, "BAD_REQUEST", "body must be {reason} or empty")
		return
	}
	reason := strings.TrimSpace(req.Reason)
	if utf8.RuneCountInString(reason) > maxReasonLen {
		httpx.WriteError(w, http.StatusBadRequest, "BAD_REQUEST", "reason is at most 500 characters")
		return
	}
	res, err := a.Runs.RevokeAgent(r.Context(), r.PathValue("id"), principal, reason)
	if err != nil {
		a.fail(w, "revoke", err)
		return
	}
	a.logger().Warn("kill switch activated", "agent_id", r.PathValue("id"), "principal", principal, "revoked_jtis", res.RevokedJTIs)
	httpx.WriteJSON(w, http.StatusOK, res)
}

const maxReasonLen = 500

type restoreRequest struct {
	Reason string `json:"reason"`
}

// restore lifts the kill switch for an agent; a reason is required and recorded.
func (a *RunsAPI) restore(w http.ResponseWriter, r *http.Request) {
	if caller := auth.Caller(r.Context()); caller != "cli" && caller != "api" {
		a.logger().Warn("agent restore denied", "caller", caller)
		httpx.WriteError(w, http.StatusForbidden, "FORBIDDEN", "only the cli or api service may restore an agent")
		return
	}
	principal := a.Admin.requireAdmin(w, r)
	if principal == "" {
		return
	}
	var req restoreRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxStartBody)).Decode(&req); err != nil {
		httpx.WriteError(w, http.StatusBadRequest, "BAD_REQUEST", "body must be {reason}")
		return
	}
	if n := utf8.RuneCountInString(strings.TrimSpace(req.Reason)); n == 0 || n > maxReasonLen {
		httpx.WriteError(w, http.StatusBadRequest, "BAD_REQUEST", "reason is required (at most 500 characters)")
		return
	}
	if err := a.Runs.RestoreAgent(r.Context(), r.PathValue("id"), principal, strings.TrimSpace(req.Reason)); err != nil {
		a.fail(w, "restore", err)
		return
	}
	a.logger().Warn("agent restored", "agent_id", r.PathValue("id"), "principal", principal)
	httpx.WriteJSON(w, http.StatusOK, map[string]string{"status": "restored"})
}
