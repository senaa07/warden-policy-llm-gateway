package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"

	"github.com/senaa07/warden/firewall/internal/approvals"
	"github.com/senaa07/warden/firewall/internal/auth"
	"github.com/senaa07/warden/firewall/internal/httpx"
)

const maxApprovalBody = 16 << 10

// ApprovalsAPI serves GET /v1/approvals, GET /v1/approvals/{id} and POST /v1/approvals/{id}/decide.
// Every route needs a service token of the cli or api: the records carry the literal text of the
// arguments, which the agent caller must never see. The principal needs the approver role, except for
// get and decide on a confirmation of their own run.
type ApprovalsAPI struct {
	Svc   *approvals.Service
	Admin *ToolsAdmin
	Log   *slog.Logger
}

// Register mounts the routes on mux, wrapped by auth (S0).
func (a *ApprovalsAPI) Register(mux *http.ServeMux, authMW func(http.Handler) http.Handler) {
	mux.Handle("GET /v1/approvals", authMW(http.HandlerFunc(a.list)))
	mux.Handle("GET /v1/approvals/{id}", authMW(http.HandlerFunc(a.get)))
	mux.Handle("POST /v1/approvals/{id}/decide", authMW(http.HandlerFunc(a.decide)))
}

func (a *ApprovalsAPI) logger() *slog.Logger {
	if a.Log != nil {
		return a.Log
	}
	return slog.Default()
}

// principal answers the caller check; it returns the acting principal or "".
//
// X-Warden-Principal is trusted because only cli/api service-token callers reach this point. The
// api (M3/M5) must therefore never forward a principal an end user supplied: it sets the header
// from its own authenticated session. Four-eyes is only as strong as that rule.
func (a *ApprovalsAPI) principal(w http.ResponseWriter, r *http.Request) string {
	if caller := auth.Caller(r.Context()); caller != "cli" && caller != "api" {
		httpx.WriteError(w, http.StatusForbidden, "FORBIDDEN", "only the cli or api service may use approvals")
		return ""
	}
	p := r.Header.Get(PrincipalHeader)
	if p == "" {
		httpx.WriteError(w, http.StatusForbidden, "APPROVER_REQUIRED", "missing "+PrincipalHeader)
		return ""
	}
	return p
}

// gate is principal plus the approver role.
func (a *ApprovalsAPI) gate(w http.ResponseWriter, r *http.Request) string {
	p := a.principal(w, r)
	if p == "" {
		return ""
	}
	ok, err := a.Admin.hasRole(r.Context(), p, "approver")
	if err != nil {
		a.logger().Error("approver role lookup", "err", err)
		httpx.WriteError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "cannot verify approver role")
		return ""
	}
	if !ok {
		httpx.WriteError(w, http.StatusForbidden, "APPROVER_REQUIRED", "principal is not an approver")
		return ""
	}
	return p
}

// decider lets the run's user through to their own confirmation; anyone else needs the approver
// role, so another user's confirmation answers exactly like an unknown id.
func (a *ApprovalsAPI) decider(w http.ResponseWriter, r *http.Request) (p string, own bool) {
	if p = a.principal(w, r); p == "" {
		return "", false
	}
	own, err := a.Svc.IsOwnConfirmation(r.Context(), r.PathValue("id"), p)
	if err != nil {
		a.logger().Error("confirmation lookup", "err", err)
		httpx.WriteError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "approval cannot be read")
		return "", false
	}
	if own {
		return p, true
	}
	return a.gate(w, r), false
}

func (a *ApprovalsAPI) list(w http.ResponseWriter, r *http.Request) {
	viewer := a.gate(w, r)
	if viewer == "" {
		return
	}
	status := "pending"
	if q := r.URL.Query(); q.Has("status") {
		status = q.Get("status")
	}
	if status == "all" {
		status = ""
	}
	if !approvals.ValidStatus(status) {
		httpx.WriteError(w, http.StatusBadRequest, "BAD_REQUEST", "status must be pending, approved, rejected, expired or all")
		return
	}
	out, err := a.Svc.List(r.Context(), status, viewer)
	if err != nil {
		a.logger().Error("list approvals", "err", err)
		httpx.WriteError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "approvals cannot be read")
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"approvals": out})
}

func (a *ApprovalsAPI) get(w http.ResponseWriter, r *http.Request) {
	viewer, own := a.decider(w, r)
	if viewer == "" {
		return
	}
	var v approvals.View
	var err error
	if own {
		v, err = a.Svc.Confirmation(r.Context(), r.PathValue("id"), viewer)
	} else {
		v, err = a.Svc.Get(r.Context(), r.PathValue("id"), viewer)
	}
	switch {
	case err == nil:
		httpx.WriteJSON(w, http.StatusOK, v)
	case errors.Is(err, approvals.ErrNotFound):
		httpx.WriteError(w, http.StatusNotFound, "NOT_FOUND", "no such approval")
	default:
		a.logger().Error("get approval", "err", err)
		httpx.WriteError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "approval cannot be read")
	}
}

type decideBody struct {
	Decision string `json:"decision"`
	Comment  string `json:"comment"`
}

func (a *ApprovalsAPI) decide(w http.ResponseWriter, r *http.Request) {
	p, own := a.decider(w, r)
	if p == "" {
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxApprovalBody))
	if err != nil {
		httpx.WriteError(w, http.StatusBadRequest, "BAD_REQUEST", "request body unreadable")
		return
	}
	var body decideBody
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil || len(body.Comment) > 2000 {
		httpx.WriteError(w, http.StatusBadRequest, "BAD_REQUEST", "body must be {decision: approve|reject, comment}")
		return
	}
	v, err := a.Svc.Decide(r.Context(), r.PathValue("id"), p, body.Decision, body.Comment)
	switch {
	case err == nil:
		httpx.WriteJSON(w, http.StatusOK, v)
	case errors.Is(err, approvals.ErrBadDecision):
		httpx.WriteError(w, http.StatusBadRequest, "BAD_REQUEST", "decision must be approve or reject")
	case errors.Is(err, approvals.ErrNotFound):
		httpx.WriteError(w, http.StatusNotFound, "NOT_FOUND", "no such approval")
	case errors.Is(err, approvals.ErrFourEyes):
		httpx.WriteError(w, http.StatusForbidden, "FOUR_EYES_REQUIRED", "the user of the run cannot decide this approval")
	case errors.Is(err, approvals.ErrAlreadyDecided):
		httpx.WriteError(w, http.StatusConflict, "ALREADY_DECIDED", "the approval was already decided")
	case errors.Is(err, approvals.ErrExpired):
		code := approvals.CodeTimeout
		if own {
			code = approvals.CodeConfirmTimeout
		}
		httpx.WriteError(w, http.StatusConflict, code, "the approval timed out")
	default:
		a.logger().Error("decide approval", "err", err)
		httpx.WriteError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "the decision could not be recorded")
	}
}
