// Package api holds the firewall's HTTP handlers.
package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/senaa07/warden/firewall/internal/auth"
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
	mux.Handle("GET /admin/tools/{id}/diff", auth(http.HandlerFunc(a.diff)))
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
	// Only the cli and the api set X-Warden-Principal from an authenticated person.
	if caller := auth.Caller(r.Context()); caller != "cli" && caller != "api" {
		httpx.WriteError(w, http.StatusForbidden, "FORBIDDEN", "only the cli or api service may use the admin routes")
		return ""
	}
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
	// The approver pins what they reviewed (the hashes the diff returned): fail closed without them.
	var req struct {
		DefinitionSHA256 string `json:"definition_sha256"`
		AnnotationSHA256 string `json:"annotation_sha256"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil || req.DefinitionSHA256 == "" {
		httpx.WriteError(w, http.StatusBadRequest, "PIN_REQUIRED", "body must carry the definition_sha256 (and annotation_sha256) from the diff")
		return
	}
	err := a.Reg.ApprovePinned(r.Context(), r.PathValue("id"), p, req.DefinitionSHA256, req.AnnotationSHA256)
	switch {
	case err == nil:
		httpx.WriteJSON(w, http.StatusOK, map[string]string{"status": "approved"})
	case errors.Is(err, registry.ErrPinMismatch):
		httpx.WriteError(w, http.StatusConflict, "TOOL_CHANGED", "the definition or its annotation changed since you reviewed it; review the diff again")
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
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"tools": defs})
}

type fieldChange struct {
	Field string          `json:"field"`
	Old   json.RawMessage `json:"old"`
	New   json.RawMessage `json:"new"`
}

// diff answers GET /admin/tools/{id}/diff: how the definition differs from the latest earlier
// version of the same tool that was ever approved (approved, quarantined, or carrying an approver).
// A first version has previous=null and no changes. The fields are the ones the CLI shows before it
// pins a changed definition.
func (a *ToolsAdmin) diff(w http.ResponseWriter, r *http.Request) {
	if a.requireAdmin(w, r) == "" {
		return
	}
	defs, err := a.Reg.List(r.Context(), "")
	if err != nil {
		httpx.WriteError(w, http.StatusInternalServerError, "INTERNAL", "list failed")
		return
	}
	var cur, prev *registry.Definition
	for _, d := range defs {
		if d.ID == r.PathValue("id") {
			cur = d
		}
	}
	if cur == nil {
		httpx.WriteError(w, http.StatusNotFound, "TOOL_NOT_FOUND", "no such tool definition")
		return
	}
	for _, o := range defs {
		if o.Server == cur.Server && o.ToolName == cur.ToolName && o.Version < cur.Version &&
			(o.Status == "approved" || o.Status == "quarantined" || o.ApprovedBy != nil) &&
			(prev == nil || o.Version > prev.Version) {
			prev = o
		}
	}
	changes := []fieldChange{}
	var previous any
	// current is the full definition the hashes below pin, so the admin reads what they approve.
	current := map[string]any{
		"description": cur.Description, "input_schema": canonJSON(cur.InputSchema), "risk": cur.Risk,
		"output_confidentiality": cur.Confidential, "sinks": canonJSON(cur.Sinks), "annotation": canonJSON(cur.Annotation),
	}
	if prev != nil {
		previous = map[string]any{"id": prev.ID, "version": prev.Version, "status": prev.Status}
		for _, f := range []struct {
			name     string
			old, cur any
		}{
			{"description", prev.Description, cur.Description},
			{"input_schema", prev.InputSchema, cur.InputSchema},
			{"risk", prev.Risk, cur.Risk},
			{"output_confidentiality", prev.Confidential, cur.Confidential},
			{"sinks", prev.Sinks, cur.Sinks},
			{"annotation", prev.Annotation, cur.Annotation},
			{"definition_sha256", prev.HashHex, cur.HashHex},
		} {
			o, n := canonJSON(f.old), canonJSON(f.cur)
			if !bytes.Equal(o, n) {
				changes = append(changes, fieldChange{Field: f.name, Old: o, New: n})
			}
		}
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{
		"id": cur.ID, "tool_name": cur.ToolName, "version": cur.Version, "status": cur.Status,
		"definition_sha256": cur.HashHex, "annotation_sha256": cur.AnnotationHashHex,
		"previous": previous, "changes": changes, "current": current,
	})
}

// canonJSON is v as compact JSON (null for nothing), so equal values compare equal bytewise.
func canonJSON(v any) json.RawMessage {
	raw, err := json.Marshal(v)
	if err != nil || len(raw) == 0 {
		return json.RawMessage("null")
	}
	var b bytes.Buffer
	if json.Compact(&b, raw) != nil {
		return raw
	}
	return b.Bytes()
}
