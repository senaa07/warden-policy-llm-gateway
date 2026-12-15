//go:build integration

package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/senaa07/warden/firewall/internal/audit"
	"github.com/senaa07/warden/firewall/internal/auth"
	"github.com/senaa07/warden/firewall/internal/testenv"
)

func TestAuditVerifyRouteAndToolCallCallers(t *testing.T) {
	ctx := context.Background()
	db := testenv.DB(t)
	run := testenv.Run(t, db)
	testenv.PurgeRunAudit(t, db, run)
	if err := db.Tx(ctx, func(tx pgx.Tx) error {
		_, err := audit.Append(ctx, tx, audit.Decision{RunID: run, Stage: "S6", Effect: "allow", BundleSHA: []byte{1}, InputSHA256: []byte{2}})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	tc := &ToolCalls{Admin: &ToolsAdmin{DB: db}, Audit: &audit.Log{DB: db}}
	mux := http.NewServeMux()
	tc.Register(mux, func(h http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			h.ServeHTTP(w, r.WithContext(auth.WithCaller(r.Context(), r.Header.Get("X-Test-Caller"))))
		})
	})
	do := func(method, path, caller, principal, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("X-Test-Caller", caller)
		if principal != "" {
			req.Header.Set(PrincipalHeader, principal)
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}
	if rec := do("GET", "/admin/audit/verify?run_id="+run, "cli", "sec", ""); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"ok":true`) {
		t.Fatalf("verify: %d %s", rec.Code, rec.Body)
	}
	if rec := do("GET", "/admin/audit/verify", "cli", "priya", ""); rec.Code != 403 {
		t.Fatalf("non-admin verify: %d", rec.Code)
	}
	if rec := do("GET", "/admin/audit/verify", "gateway", "sec", ""); rec.Code != 403 {
		t.Fatalf("wrong caller verify: %d", rec.Code)
	}
	if rec := do("POST", "/v1/toolcalls", "gateway", "", `{}`); rec.Code != 403 {
		t.Fatalf("wrong caller toolcalls: %d", rec.Code)
	}
	if rec := do("POST", "/v1/toolcalls", "api", "", `{"run_id":"r","label":"trusted"}`); rec.Code != 400 {
		t.Fatalf("unknown field: %d %s", rec.Code, rec.Body)
	}
}
