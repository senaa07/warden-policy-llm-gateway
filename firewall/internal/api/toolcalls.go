package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"

	"github.com/senaa07/warden/firewall/internal/audit"
	"github.com/senaa07/warden/firewall/internal/auth"
	"github.com/senaa07/warden/firewall/internal/httpx"
	"github.com/senaa07/warden/firewall/internal/pipeline"
)

const maxToolCallBody = 4 << 20

// CapabilityHeader carries the run's capability token ("Capability <token>"). The service token
// owns Authorization (Bearer), so the capability travels in its own header.
const CapabilityHeader = "X-Warden-Capability"

// ToolCalls serves POST /v1/toolcalls and GET /admin/audit/verify.
type ToolCalls struct {
	Pipe  *pipeline.Pipeline
	Log   *slog.Logger
	Admin *ToolsAdmin
	Audit *audit.Log
	// Results takes the posted result of executor=external calls (nil: the route answers 503).
	Results *pipeline.ToolExecutor
}

// Register mounts the routes on mux, wrapped by auth (S0: the service-token middleware).
func (t *ToolCalls) Register(mux *http.ServeMux, auth func(http.Handler) http.Handler) {
	mux.Handle("POST /v1/toolcalls", auth(http.HandlerFunc(t.decide)))
	mux.Handle("POST /v1/toolcalls/{id}/result", auth(http.HandlerFunc(t.result)))
	mux.Handle("GET /admin/audit/verify", auth(http.HandlerFunc(t.verify)))
}

func (t *ToolCalls) logger() *slog.Logger {
	if t.Log != nil {
		return t.Log
	}
	return slog.Default()
}

func (t *ToolCalls) decide(w http.ResponseWriter, r *http.Request) {
	if caller := auth.Caller(r.Context()); caller != "api" && caller != "adapter" {
		t.logger().Warn("tool call denied", "caller", caller)
		httpx.WriteError(w, http.StatusForbidden, "FORBIDDEN", "only the api or adapter service may submit tool calls")
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxToolCallBody))
	if err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			httpx.WriteError(w, http.StatusRequestEntityTooLarge, "BODY_TOO_LARGE", "request body too large")
			return
		}
		httpx.WriteError(w, http.StatusBadRequest, "BAD_REQUEST", "request body unreadable")
		return
	}
	req, err := pipeline.ParseRequest(raw)
	if err != nil {
		httpx.WriteError(w, http.StatusBadRequest, "BAD_REQUEST", "body must be {run_id, step, tool, args, executor}")
		return
	}
	// The capability token is consumed here and never forwarded: it is not part of the request
	// the pipeline stores, logs or hands to tool servers (FR-02).
	token := strings.TrimPrefix(r.Header.Get(CapabilityHeader), "Capability ")
	r.Header.Del(CapabilityHeader)
	out := t.Pipe.Decide(r.Context(), req, token)
	status := http.StatusOK
	if out.Status == pipeline.StatusBlocked {
		status = http.StatusForbidden
		if out.Code == pipeline.CodeAuditUnavailable {
			status = http.StatusServiceUnavailable
		}
	}
	// status=failed (allowed, then the execution failed) is a 200: the decision stands and the
	// body says what happened; the output value, if any, is untrusted.
	httpx.WriteJSON(w, status, out)
}

type resultBody struct {
	Content string `json:"content"`
	IsError bool   `json:"is_error"`
}

// result is S10 for executor=external calls: POST /v1/toolcalls/{id}/result.
func (t *ToolCalls) result(w http.ResponseWriter, r *http.Request) {
	if caller := auth.Caller(r.Context()); caller != "api" && caller != "adapter" {
		httpx.WriteError(w, http.StatusForbidden, "FORBIDDEN", "only the api or adapter service may post tool results")
		return
	}
	if t.Results == nil {
		httpx.WriteError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "tool results are not enabled")
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxToolCallBody))
	if err != nil {
		httpx.WriteError(w, http.StatusBadRequest, "BAD_REQUEST", "request body unreadable")
		return
	}
	var body resultBody
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil {
		httpx.WriteError(w, http.StatusBadRequest, "BAD_REQUEST", "body must be {content, is_error}")
		return
	}
	token := strings.TrimPrefix(r.Header.Get(CapabilityHeader), "Capability ")
	r.Header.Del(CapabilityHeader)
	out, err := t.Results.Result(r.Context(), r.PathValue("id"), token, body.Content, body.IsError)
	var re *pipeline.ResultError
	switch {
	case errors.As(err, &re):
		httpx.WriteError(w, re.Status, re.Code, re.Msg)
	case err != nil:
		t.logger().Error("tool result", "tool_call", r.PathValue("id"), "err", err)
		httpx.WriteError(w, http.StatusServiceUnavailable, "RESULT_UNAVAILABLE", "the result could not be stored")
	default:
		httpx.WriteJSON(w, http.StatusOK, out)
	}
}

func (t *ToolCalls) verify(w http.ResponseWriter, r *http.Request) {
	if caller := auth.Caller(r.Context()); caller != "cli" && caller != "api" {
		httpx.WriteError(w, http.StatusForbidden, "FORBIDDEN", "only the cli or api service may verify the audit log")
		return
	}
	if t.Admin.requireAdmin(w, r) == "" {
		return
	}
	brk, err := t.Audit.Verify(r.Context(), r.URL.Query().Get("run_id"))
	if err != nil {
		t.logger().Error("audit verify", "err", err)
		httpx.WriteError(w, http.StatusServiceUnavailable, "AUDIT_UNAVAILABLE", "audit log unavailable")
		return
	}
	if brk != nil {
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"ok": false, "break": brk})
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"ok": true})
}
