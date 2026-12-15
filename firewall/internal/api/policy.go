package api

import (
	"encoding/json"
	"errors"
	"io"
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
}

type activateRequest struct {
	YAML string            `json:"yaml"`
	Rego map[string]string `json:"rego"`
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
		httpx.WriteError(w, http.StatusRequestEntityTooLarge, "BUNDLE_TOO_LARGE", "request body unreadable or too large")
		return
	}
	var req activateRequest
	if err := json.Unmarshal(body, &req); err != nil || req.YAML == "" {
		httpx.WriteError(w, http.StatusBadRequest, "POLICY_INVALID", "body must be {\"yaml\": ..., \"rego\": {path: source}}")
		return
	}
	files := make(map[string][]byte, len(req.Rego))
	for path, src := range req.Rego {
		files[path] = []byte(src)
	}
	// Compile first: a bundle that does not compile never touches the database or object store.
	b, err := policy.Compile([]byte(req.YAML), files)
	if err != nil {
		httpx.WriteError(w, http.StatusBadRequest, "POLICY_INVALID", err.Error())
		return
	}
	if b.Name != r.PathValue("name") {
		httpx.WriteError(w, http.StatusBadRequest, "POLICY_INVALID", "bundle agent does not match the URL name")
		return
	}
	id, err := p.Act.Activate(r.Context(), b, "agent:"+b.Name, principal)
	switch {
	case err == nil:
	case errors.Is(err, policy.ErrVersionConflict):
		httpx.WriteError(w, http.StatusConflict, "POLICY_VERSION_CONFLICT", err.Error())
		return
	default:
		httpx.WriteError(w, http.StatusInternalServerError, "POLICY_ACTIVATION_FAILED", "activation failed; the previous bundle stays active")
		return
	}
	if b.Name == p.LiveName {
		p.Live.Set(policy.NewEngine(b))
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]string{"bundle_id": id, "sha256": b.Hex()})
}
