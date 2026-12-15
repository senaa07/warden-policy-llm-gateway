// Package api holds the firewall's HTTP handlers.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/senaa07/warden/firewall/internal/httpx"
	"github.com/senaa07/warden/firewall/internal/registry"
	"github.com/senaa07/warden/firewall/internal/store"
)

// PrincipalHeader names the acting admin principal (plan proposal 3).
const PrincipalHeader = "X-Warden-Principal"

// ToolsAdmin serves /admin/tools routes.
type ToolsAdmin struct {
	Reg *registry.Registry
	DB  *store.DB
}

// Register mounts the routes on mux, wrapped by auth (service-token middleware).
func (a *ToolsAdmin) Register(mux *http.ServeMux, auth func(http.Handler) http.Handler) {
	mux.Handle("POST /admin/tools/sync", auth(http.HandlerFunc(a.sync)))
	mux.Handle("POST /admin/tools/{id}/approve", auth(http.HandlerFunc(a.approve)))
	mux.Handle("GET /admin/tools", auth(http.HandlerFunc(a.list)))
}

// hasRole checks that the principal exists, is enabled and carries role in attributes.roles.
func (a *ToolsAdmin) hasRole(ctx context.Context, principal, role string) (bool, error) {
	var ok bool
	err := a.DB.Pool.QueryRow(ctx, `
		SELECT EXISTS (SELECT 1 FROM principals WHERE id=$1 AND disabled_at IS NULL
		               AND attributes->'roles' ? $2)`, principal, role).Scan(&ok)
	return ok, err
}

// requireAdmin writes the error response and returns "" unless the caller is an admin.
func (a *ToolsAdmin) requireAdmin(w http.ResponseWriter, r *http.Request) string {
	p := r.Header.Get(PrincipalHeader)
	if p == "" {
		httpx.WriteError(w, http.StatusForbidden, "ADMIN_REQUIRED", "missing "+PrincipalHeader)
		return ""
	}
	ok, err := a.hasRole(r.Context(), p, "admin")
	if err != nil {
		httpx.WriteError(w, http.StatusServiceUnavailable, "AUDIT_UNAVAILABLE", "cannot verify admin role")
		return ""
	}
	if !ok {
		httpx.WriteError(w, http.StatusForbidden, "ADMIN_REQUIRED", "principal is not an admin")
		return ""
	}
	return p
}

func (a *ToolsAdmin) sync(w http.ResponseWriter, r *http.Request) {
	if a.requireAdmin(w, r) == "" {
		return
	}
	servers := a.Reg.Servers()
	if s := r.URL.Query().Get("server"); s != "" {
		servers = []string{s}
	}
	reports := make([]registry.SyncReport, 0, len(servers))
	failures := map[string]string{}
	for _, s := range servers {
		rep, err := a.Reg.Sync(r.Context(), s)
		if err != nil {
			failures[s] = err.Error()
			continue
		}
		reports = append(reports, rep)
	}
	status := http.StatusOK
	if len(failures) > 0 {
		status = http.StatusBadGateway
	}
	httpx.WriteJSON(w, status, map[string]any{"reports": reports, "failures": failures})
}

func (a *ToolsAdmin) approve(w http.ResponseWriter, r *http.Request) {
	p := a.requireAdmin(w, r)
	if p == "" {
		return
	}
	err := a.Reg.Approve(r.Context(), r.PathValue("id"), p)
	switch {
	case err == nil:
		httpx.WriteJSON(w, http.StatusOK, map[string]string{"status": "approved"})
	case errors.Is(err, registry.ErrNotPending):
		httpx.WriteError(w, http.StatusConflict, "NOT_PENDING_REVIEW", err.Error())
	default:
		httpx.WriteError(w, http.StatusInternalServerError, "INTERNAL", "approve failed")
	}
}

func (a *ToolsAdmin) list(w http.ResponseWriter, r *http.Request) {
	if a.requireAdmin(w, r) == "" {
		return
	}
	defs, err := a.Reg.List(r.Context(), r.URL.Query().Get("server"))
	if err != nil {
		httpx.WriteError(w, http.StatusInternalServerError, "INTERNAL", "list failed")
		return
	}
	if defs == nil {
		defs = []*registry.Definition{}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"tools": defs})
}
