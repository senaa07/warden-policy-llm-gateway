package api

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"

	"github.com/senaa07/warden/firewall/internal/httpx"
	"github.com/senaa07/warden/firewall/internal/policy"
)

const maxBundleBody = 1 << 20

// PolicyAdmin serves POST /admin/policy/{name}/activate.
type PolicyAdmin struct {
	Admin    *ToolsAdmin // reused for the admin-role check
	Act      *policy.Activator
	Live     *policy.Holder // engine swapped in when LiveName is activated
	LiveName string
	Log      *slog.Logger
}

type activateRequest struct {
	// Version without yaml re-activates an already stored version of the bundle (a rollback).
	Version string            `json:"version"`
	YAML    string            `json:"yaml"`
	Rego    map[string]string `json:"rego"`
}

// Register mounts the route on mux, wrapped by auth (service-token middleware).
func (p *PolicyAdmin) Register(mux *http.ServeMux, auth func(http.Handler) http.Handler) {
	mux.Handle("POST /admin/policy/{name}/activate", auth(http.HandlerFunc(p.activate)))
}

func (p *PolicyAdmin) activate(w http.ResponseWriter, r *http.Request) {
	principal := p.Admin.requireAdmin(w, r)
	if principal == "" {
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBundleBody))
	if err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			httpx.WriteError(w, http.StatusRequestEntityTooLarge, "BUNDLE_TOO_LARGE", "request body exceeds 1 MiB")
			return
		}
		p.logger().Warn("policy activate: reading request body", "err", err, "principal", principal)
		httpx.WriteError(w, http.StatusBadRequest, "BAD_REQUEST", "request body unreadable")
		return
	}
	var req activateRequest
	if err := json.Unmarshal(body, &req); err != nil || (req.YAML == "") == (req.Version == "") {
		httpx.WriteError(w, http.StatusBadRequest, "POLICY_INVALID", "body must be {\"yaml\": ..., \"rego\": {path: source}} or {\"version\": ...}")
		return
	}
	var b *policy.Bundle
	if req.Version != "" {
		b, err = p.Act.LoadVersion(r.Context(), r.PathValue("name"), req.Version)
		switch {
		case err == nil:
		case errors.Is(err, policy.ErrVersionNotFound):
			httpx.WriteError(w, http.StatusNotFound, "POLICY_VERSION_NOT_FOUND", "no stored bundle with that name and version")
			return
		default:
			p.logger().Error("policy re-activate: load", "err", err, "principal", principal)
			httpx.WriteError(w, http.StatusInternalServerError, "POLICY_ACTIVATION_FAILED", "activation failed; the previous bundle stays active")
			return
		}
	} else {
		files := make(map[string][]byte, len(req.Rego))
		for path, src := range req.Rego {
			files[path] = []byte(src)
		}
		// Compile first: a bundle that does not compile never touches the database or object store.
		b, err = policy.Compile([]byte(req.YAML), files)
		if err != nil {
			httpx.WriteError(w, http.StatusBadRequest, "POLICY_INVALID", err.Error())
			return
		}
	}
	if b.Name != r.PathValue("name") {
		httpx.WriteError(w, http.StatusBadRequest, "POLICY_INVALID", "bundle agent does not match the URL name")
		return
	}
	var from string
	if err := p.Admin.DB.Pool.QueryRow(r.Context(), `SELECT COALESCE(max(version), '') FROM policy_bundles WHERE name=$1 AND status='active'`, b.Name).Scan(&from); err != nil {
		p.logger().Error("policy activate: reading the active version", "err", err, "principal", principal)
		httpx.WriteError(w, http.StatusInternalServerError, "POLICY_ACTIVATION_FAILED", "activation failed; the previous bundle stays active")
		return
	}
	id, err := p.Act.Activate(r.Context(), b, "agent:"+b.Name, principal)
	switch {
	case err == nil:
	case errors.Is(err, policy.ErrVersionConflict):
		httpx.WriteError(w, http.StatusConflict, "POLICY_VERSION_CONFLICT", err.Error())
		return
	case errors.Is(err, policy.ErrLabelsOffForbidden):
		p.logger().Warn("policy activate refused: labels off", "bundle", b.Name, "version", b.Version, "principal", principal)
		httpx.WriteError(w, http.StatusForbidden, "LABELS_OFF_FORBIDDEN", "labels may be switched off only for evaluation agents (agentdojo-*)")
		return
	case errors.Is(err, policy.ErrUnknownAgent):
		p.logger().Warn("policy activate failed", "err", err, "bundle", b.Name, "version", b.Version, "principal", principal)
		httpx.WriteError(w, http.StatusNotFound, "AGENT_NOT_FOUND", "no agent for this bundle name")
		return
	case errors.Is(err, policy.ErrObjectStore):
		p.logger().Error("policy activate failed", "err", err, "bundle", b.Name, "version", b.Version, "principal", principal)
		httpx.WriteError(w, http.StatusBadGateway, "POLICY_STORE_UNAVAILABLE", "object store unavailable; the previous bundle stays active")
		return
	default:
		p.logger().Error("policy activate failed", "err", err, "bundle", b.Name, "version", b.Version, "principal", principal)
		httpx.WriteError(w, http.StatusInternalServerError, "POLICY_ACTIVATION_FAILED", "activation failed; the previous bundle stays active")
		return
	}
	if b.Name == p.LiveName {
		p.Live.Set(policy.NewEngine(b))
	}
	// Who moved which bundle from which version to which (a rollback to a weaker one shows here).
	details, _ := json.Marshal(map[string]string{"by": principal, "name": b.Name, "from": from, "to": b.Version, "sha256": b.Hex()})
	if _, err := p.Admin.DB.Pool.Exec(r.Context(), `INSERT INTO security_events (kind, severity, details) VALUES ('policy_activated', 'high', $1)`, details); err != nil {
		p.logger().Error("policy activate: security event not written", "err", err, "bundle", b.Name, "version", b.Version, "principal", principal)
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]string{"bundle_id": id, "sha256": b.Hex()})
}

func (p *PolicyAdmin) logger() *slog.Logger {
	if p.Log != nil {
		return p.Log
	}
	return slog.Default()
}
