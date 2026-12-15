//go:build integration

package api

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/senaa07/warden/firewall/internal/registry"
	"github.com/senaa07/warden/firewall/internal/testenv"
)

func TestAdminRequiresAdminRole(t *testing.T) {
	db := testenv.DB(t)
	a := &ToolsAdmin{Reg: registry.New(db, testenv.Redis(t), nil, nil, nil), DB: db}
	mux := http.NewServeMux()
	a.Register(mux, func(h http.Handler) http.Handler { return h })
	for _, tc := range []struct {
		principal string
		want      int
	}{{"", 403}, {"alice", 403}, {"priya", 403}, {"nobody", 403}, {"sec", 200}} {
		req := httptest.NewRequest(http.MethodGet, "/admin/tools?server=none-such", nil)
		if tc.principal != "" {
			req.Header.Set(PrincipalHeader, tc.principal)
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != tc.want {
			t.Errorf("%q: got %d want %d: %s", tc.principal, rec.Code, tc.want, rec.Body)
		}
	}
	req := httptest.NewRequest(http.MethodPost, "/admin/tools/does-not-exist/approve", nil)
	req.Header.Set(PrincipalHeader, "sec")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict {
		t.Errorf("approve missing: %d %s", rec.Code, rec.Body)
	}
}
