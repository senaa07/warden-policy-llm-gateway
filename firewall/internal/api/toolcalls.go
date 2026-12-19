package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/senaa07/warden/firewall/internal/audit"
	"github.com/senaa07/warden/firewall/internal/auth"
	"github.com/senaa07/warden/firewall/internal/httpx"
	"github.com/senaa07/warden/firewall/internal/pipeline"
	"github.com/senaa07/warden/firewall/internal/telemetry"
)

const (
	maxToolCallBody = 4 << 20
	// pgUniqueViolation is the SQLSTATE of a duplicate primary key (an already anchored day).
	pgUniqueViolation = "23505"
)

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
	mux.Handle("POST /admin/audit/anchor", auth(http.HandlerFunc(t.anchor)))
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
	// names the span "firewall · decide <tool>", but only for a tool the registry knows: a made-up
	// name would be a new span name per call
	detail := "unknown"
	if t.Pipe.Pins != nil {
		if _, ok := t.Pipe.Pins.Pinned(req.Tool); ok {
			detail = req.Tool
		}
	}
	telemetry.SetOperationDetail(r.Context(), detail)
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
	// ChunkIDs is the rag.search result: ids only, labels are read by the firewall. nil = absent.
	ChunkIDs *[]string `json:"chunk_ids"`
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
		httpx.WriteError(w, http.StatusBadRequest, "BAD_REQUEST", "body must be {content, is_error} or {chunk_ids}")
		return
	}
	if body.ChunkIDs != nil && (body.Content != "" || body.IsError || len(*body.ChunkIDs) > pipeline.MaxRagChunks) {
		httpx.WriteError(w, http.StatusBadRequest, "BAD_REQUEST", "chunk_ids takes no content or is_error and at most 20 ids")
		return
	}
	token := strings.TrimPrefix(r.Header.Get(CapabilityHeader), "Capability ")
	r.Header.Del(CapabilityHeader)
	var out pipeline.ResultOutcome
	if body.ChunkIDs != nil {
		out, err = t.Results.ResultChunks(r.Context(), r.PathValue("id"), token, *body.ChunkIDs)
	} else {
		out, err = t.Results.Result(r.Context(), r.PathValue("id"), token, body.Content, body.IsError)
	}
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
	runID, day := r.URL.Query().Get("run_id"), r.URL.Query().Get("day")
	if runID != "" && day != "" {
		httpx.WriteError(w, http.StatusBadRequest, "BAD_REQUEST", "run_id and day are mutually exclusive")
		return
	}
	if day != "" {
		if _, err := time.Parse("2006-01-02", day); err != nil {
			httpx.WriteError(w, http.StatusBadRequest, "BAD_REQUEST", "day must be YYYY-MM-DD")
			return
		}
	}
	// run_id: that run's chain only. day: that day's anchor only. Neither: every chain, then every
	// anchor and every closed day that lacks one.
	if day == "" {
		brk, err := t.Audit.Verify(r.Context(), runID)
		if err != nil {
			t.logger().Error("audit verify", "err", err)
			httpx.WriteError(w, http.StatusServiceUnavailable, "AUDIT_UNAVAILABLE", "audit log unavailable")
			return
		}
		if brk != nil {
			httpx.WriteJSON(w, http.StatusOK, map[string]any{"ok": false, "break": brk})
			return
		}
	}
	if runID == "" {
		abrk, err := t.Audit.VerifyAnchors(r.Context(), day)
		if err != nil {
			t.logger().Error("audit verify anchors", "err", err)
			httpx.WriteError(w, http.StatusServiceUnavailable, "AUDIT_UNAVAILABLE", "audit anchors unavailable")
			return
		}
		if abrk != nil {
			httpx.WriteJSON(w, http.StatusOK, map[string]any{"ok": false, "anchor_break": abrk})
			return
		}
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// anchor stores the Merkle anchor of one UTC day (default: yesterday), the manual twin of the
// nightly job. A day that is already anchored is 409: anchors are never overwritten.
func (t *ToolCalls) anchor(w http.ResponseWriter, r *http.Request) {
	if caller := auth.Caller(r.Context()); caller != "cli" {
		httpx.WriteError(w, http.StatusForbidden, "FORBIDDEN", "only the cli service may anchor the audit log")
		return
	}
	if t.Admin.requireAdmin(w, r) == "" {
		return
	}
	day := time.Now().UTC().AddDate(0, 0, -1)
	if q := r.URL.Query().Get("day"); q != "" {
		d, err := time.Parse("2006-01-02", q)
		if err != nil {
			httpx.WriteError(w, http.StatusBadRequest, "BAD_REQUEST", "day must be YYYY-MM-DD")
			return
		}
		day = d
	}
	if !audit.DayClosed(day, time.Now()) {
		httpx.WriteError(w, http.StatusBadRequest, "BAD_REQUEST", "only a closed UTC day (ended at least "+audit.AnchorGrace.String()+" ago) can be anchored")
		return
	}
	n, err := t.Audit.Anchor(r.Context(), day)
	var pg *pgconn.PgError
	switch {
	case err == nil:
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"day": day.Format("2006-01-02"), "runs_included": n})
	case errors.As(err, &pg) && pg.Code == pgUniqueViolation:
		httpx.WriteError(w, http.StatusConflict, "ALREADY_ANCHORED", "this day is already anchored")
	default:
		t.logger().Error("audit anchor", "err", err)
		httpx.WriteError(w, http.StatusServiceUnavailable, "AUDIT_UNAVAILABLE", "audit log unavailable")
	}
}
