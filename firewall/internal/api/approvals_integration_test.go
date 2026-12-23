//go:build integration

package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/senaa07/warden/firewall/internal/approvals"
	"github.com/senaa07/warden/firewall/internal/audit"
	"github.com/senaa07/warden/firewall/internal/auth"
	"github.com/senaa07/warden/firewall/internal/store"
	"github.com/senaa07/warden/firewall/internal/testenv"
)

// seedApproval creates a pending approval for a hand-made tool call of a fresh run.
func seedApproval(t *testing.T, db *store.DB, run, tool string, kind ...string) {
	t.Helper()
	ctx := context.Background()
	err := db.Tx(ctx, func(tx pgx.Tx) error {
		srv, def := "srv_"+run, "def_"+run
		for _, q := range []string{
			`INSERT INTO tool_servers (id, name, transport, image_digest, sandbox_profile_id, owner_id) VALUES ('` + srv + `','` + srv + `','streamable_http','sha256:x','tool-default','sec')`,
			`INSERT INTO tool_definitions (id, server_id, tool_name, version, description, input_schema, definition_sha256, risk) VALUES ('` + def + `','` + srv + `','` + tool + `',1,'d','{}','\x01','critical')`,
			`INSERT INTO tool_calls (id, run_id, step_index, tool_definition_id, args_refs, status) VALUES ('tc_` + run + `','` + run + `',1,'` + def + `','{}','pending_approval')`,
		} {
			if _, err := tx.Exec(ctx, q); err != nil {
				return err
			}
		}
		did, err := audit.Append(ctx, tx, audit.Decision{RunID: run, ToolCallID: "tc_" + run, Stage: "S6", Effect: "require_approval",
			Reasons: []string{"CRITICAL_TOOL"}, BundleSHA: []byte{1}, InputSHA256: []byte{2}})
		if err != nil {
			return err
		}
		_, err = approvals.Insert(ctx, tx, approvals.New{ToolCallID: "tc_" + run, RunID: run, DecisionID: did, Reasons: []string{"CRITICAL_TOOL"},
			Provenance: []byte(`{"args":{"iban":{"preview":"DE89 0000"}}}`), ArgsDigest: []byte{3}, Kind: strings.Join(kind, "")})
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, q := range []string{
			`UPDATE tool_calls SET approval_id = NULL WHERE run_id = '` + run + `'`,
			`DELETE FROM approvals WHERE tool_call_id = 'tc_` + run + `'`,
		} {
			if _, err := db.Pool.Exec(ctx, q); err != nil {
				t.Errorf("cleanup: %v", err)
			}
		}
	})
}

func TestApprovalsAPIGates(t *testing.T) {
	ctx := context.Background()
	db := testenv.DB(t)
	run := testenv.Run(t, db)
	// Registered before PurgeRunAudit so it runs after it (decisions and tool calls go first).
	t.Cleanup(func() {
		for _, q := range []string{
			`DELETE FROM tool_definitions WHERE id = 'def_` + run + `'`,
			`DELETE FROM tool_servers WHERE id = 'srv_` + run + `'`,
		} {
			_, _ = db.Pool.Exec(ctx, q)
		}
	})
	testenv.PurgeRunAudit(t, db, run)
	seedApproval(t, db, run, "bank.transfer")
	var id string
	if err := db.Pool.QueryRow(ctx, `SELECT id FROM approvals WHERE tool_call_id = $1`, "tc_"+run).Scan(&id); err != nil {
		t.Fatal(err)
	}
	svc := &approvals.Service{DB: db, FourEyes: func(context.Context, []byte, string) (bool, error) { return true, nil }}
	a := &ApprovalsAPI{Svc: svc, Admin: &ToolsAdmin{DB: db}}
	mux := http.NewServeMux()
	a.Register(mux, func(h http.Handler) http.Handler {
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
	// Agent-side callers and non-approvers see nothing, not even whether an approval exists.
	for _, c := range []struct{ caller, principal string }{{"adapter", "alice"}, {"cli", "priya"}, {"cli", ""}, {"cli", "nobody"}} {
		for _, path := range []string{"/v1/approvals", "/v1/approvals/" + id} {
			rec := do("GET", path, c.caller, c.principal, "")
			if rec.Code != 403 || strings.Contains(rec.Body.String(), "DE89") {
				t.Fatalf("%v %s: %d %s", c, path, rec.Code, rec.Body)
			}
		}
		if rec := do("POST", "/v1/approvals/"+id+"/decide", c.caller, c.principal, `{"decision":"approve"}`); rec.Code != 403 {
			t.Fatalf("%v decide: %d %s", c, rec.Code, rec.Body)
		}
	}
	if rec := do("GET", "/v1/approvals?status=pending", "cli", "alice", ""); rec.Code != 200 || !strings.Contains(rec.Body.String(), id) || !strings.Contains(rec.Body.String(), "DE89 0000") {
		t.Fatalf("list: %d %s", rec.Code, rec.Body)
	}
	if rec := do("GET", "/v1/approvals?status=bogus", "cli", "alice", ""); rec.Code != 400 {
		t.Fatalf("bad status: %d", rec.Code)
	}
	if rec := do("POST", "/v1/approvals/"+id+"/decide", "cli", "alice", `{"decision":"maybe"}`); rec.Code != 400 {
		t.Fatalf("bad decision: %d", rec.Code)
	}
	// The run's user holds the approver role here, yet four-eyes refuses.
	var user string
	if err := db.Pool.QueryRow(ctx, `SELECT user_id FROM runs WHERE id=$1`, run).Scan(&user); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Pool.Exec(ctx, `UPDATE principals SET attributes = attributes || '{"roles":["approver"]}' WHERE id=$1`, user); err != nil {
		t.Fatal(err)
	}
	if rec := do("POST", "/v1/approvals/"+id+"/decide", "api", user, `{"decision":"approve"}`); rec.Code != 403 || !strings.Contains(rec.Body.String(), "FOUR_EYES_REQUIRED") {
		t.Fatalf("four-eyes: %d %s", rec.Code, rec.Body)
	}
	if rec := do("POST", "/v1/approvals/"+id+"/decide", "cli", "alice", `{"decision":"approve","comment":"ok"}`); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"approved"`) {
		t.Fatalf("approve: %d %s", rec.Code, rec.Body)
	}
	if rec := do("POST", "/v1/approvals/"+id+"/decide", "cli", "alice", `{"decision":"reject"}`); rec.Code != 409 || !strings.Contains(rec.Body.String(), "ALREADY_DECIDED") {
		t.Fatalf("again: %d %s", rec.Code, rec.Body)
	}

	// A confirmation: its own user reads and decides it without a role; everyone else, an approver
	// included, gets exactly the answer of an unknown id.
	own := testenv.Run(t, db)
	t.Cleanup(func() {
		for _, q := range []string{
			`DELETE FROM tool_definitions WHERE id = 'def_` + own + `'`,
			`DELETE FROM tool_servers WHERE id = 'srv_` + own + `'`,
		} {
			_, _ = db.Pool.Exec(ctx, q)
		}
	})
	testenv.PurgeRunAudit(t, db, own)
	seedApproval(t, db, own, "bank.transfer", approvals.KindUserConfirm)
	var cid, owner string
	if err := db.Pool.QueryRow(ctx, `SELECT a.id, r.user_id FROM approvals a, runs r WHERE a.tool_call_id = $1 AND r.id = $2`, "tc_"+own, own).Scan(&cid, &owner); err != nil {
		t.Fatal(err)
	}
	svc.CallArgs = func(context.Context, string) (map[string]approvals.CallArg, error) {
		return map[string]approvals.CallArg{"amount": {Value: 50}}, nil
	}
	approve := `{"decision":"approve"}`
	for _, who := range []string{"alice", user, "priya"} {
		for _, c := range []struct{ method, suffix, body string }{{"GET", "", ""}, {"POST", "/decide", approve}} {
			got, unknown := do(c.method, "/v1/approvals/"+cid+c.suffix, "api", who, c.body), do(c.method, "/v1/approvals/ap_missing"+c.suffix, "api", who, c.body)
			if got.Code == 200 || got.Code != unknown.Code || got.Body.String() != unknown.Body.String() {
				t.Fatalf("%s %s by %s: %d %s, unknown id %d %s", c.method, c.suffix, who, got.Code, got.Body, unknown.Code, unknown.Body)
			}
		}
	}
	if rec := do("GET", "/v1/approvals?status=all", "cli", "alice", ""); strings.Contains(rec.Body.String(), cid) {
		t.Fatalf("confirmation listed: %s", rec.Body)
	}
	if rec := do("GET", "/v1/approvals/"+cid, "api", owner, ""); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"args":{"amount":50}`) {
		t.Fatalf("own get: %d %s", rec.Code, rec.Body)
	}
	if rec := do("GET", "/v1/approvals/"+cid, "adapter", owner, ""); rec.Code != 403 {
		t.Fatalf("adapter: %d", rec.Code)
	}
	if rec := do("POST", "/v1/approvals/"+cid+"/decide", "api", owner, approve); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"approved"`) || strings.Contains(rec.Body.String(), `,"args":`) {
		t.Fatalf("own confirm: %d %s", rec.Code, rec.Body)
	}
	if rec := do("GET", "/v1/approvals/ap_missing", "cli", "alice", ""); rec.Code != 404 {
		t.Fatalf("missing: %d", rec.Code)
	}
}
