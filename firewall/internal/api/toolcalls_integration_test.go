//go:build integration

package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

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
	// Anchor route: cli + admin only, finished UTC days only, a day is anchored once.
	day := time.Now().UTC().AddDate(0, 0, -950).Format("2006-01-02")
	testenv.PurgeAnchor(t, db, day)
	if rec := do("POST", "/admin/audit/anchor?day="+day, "api", "sec", ""); rec.Code != 403 {
		t.Fatalf("non-cli anchor: %d", rec.Code)
	}
	if rec := do("POST", "/admin/audit/anchor?day="+day, "cli", "priya", ""); rec.Code != 403 {
		t.Fatalf("non-admin anchor: %d", rec.Code)
	}
	if rec := do("POST", "/admin/audit/anchor?day=nope", "cli", "sec", ""); rec.Code != 400 {
		t.Fatalf("bad day: %d", rec.Code)
	}
	if rec := do("POST", "/admin/audit/anchor?day="+time.Now().UTC().Format("2006-01-02"), "cli", "sec", ""); rec.Code != 400 {
		t.Fatalf("today anchored: %d", rec.Code)
	}
	if rec := do("POST", "/admin/audit/anchor?day="+day, "cli", "sec", ""); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"runs_included":0`) {
		t.Fatalf("anchor: %d %s", rec.Code, rec.Body)
	}
	if rec := do("POST", "/admin/audit/anchor?day="+day, "cli", "sec", ""); rec.Code != 409 || !strings.Contains(rec.Body.String(), "ALREADY_ANCHORED") {
		t.Fatalf("second anchor: %d %s", rec.Code, rec.Body)
	}
	// Scoped to this test's own day: a whole-log walk would also see tamper tests running in
	// other packages against the same database.
	if rec := do("GET", "/admin/audit/verify?day="+day, "cli", "sec", ""); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"ok":true`) {
		t.Fatalf("anchor verify of the test day: %d %s", rec.Code, rec.Body)
	}
	for _, q := range []string{"?day=nope", "?day=" + day + "&run_id=" + run} {
		if rec := do("GET", "/admin/audit/verify"+q, "cli", "sec", ""); rec.Code != 400 {
			t.Fatalf("verify%s: %d", q, rec.Code)
		}
	}
	if rec := do("POST", "/v1/toolcalls", "gateway", "", `{}`); rec.Code != 403 {
		t.Fatalf("wrong caller toolcalls: %d", rec.Code)
	}
	if rec := do("POST", "/v1/toolcalls", "api", "", `{"run_id":"r","label":"trusted"}`); rec.Code != 400 {
		t.Fatalf("unknown field: %d %s", rec.Code, rec.Body)
	}
}
