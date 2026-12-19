//go:build integration

package api

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/senaa07/warden/firewall/internal/auth"
	"github.com/senaa07/warden/firewall/internal/capability"
	"github.com/senaa07/warden/firewall/internal/pipeline"
	"github.com/senaa07/warden/firewall/internal/registry"
	"github.com/senaa07/warden/firewall/internal/testenv"
	"github.com/senaa07/warden/firewall/internal/values"
)

func TestResultRoute(t *testing.T) {
	ctx := context.Background()
	db, rdb := testenv.DB(t), testenv.Redis(t)
	run := testenv.Run(t, db)
	server := "rs" + strings.ReplaceAll(uuid.NewString(), "-", "")[:8]
	tool := server + ".do"
	defID := "tdef_" + uuid.NewString()
	for _, q := range []string{
		`INSERT INTO tool_servers (id, name, transport, image_digest, sandbox_profile_id, owner_id) VALUES ('` + server + `','` + server + `','streamable_http','x','tool-default','sec')`,
		`INSERT INTO tool_definitions (id, server_id, tool_name, version, description, input_schema, definition_sha256, risk, status)
		 VALUES ('` + defID + `','` + server + `','` + tool + `',1,'d','{}','\x01','low','approved')`,
	} {
		if _, err := db.Pool.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		for _, q := range []string{`DELETE FROM tool_definitions WHERE server_id='` + server + `'`, `DELETE FROM tool_servers WHERE id='` + server + `'`} {
			if _, err := db.Pool.Exec(ctx, q); err != nil {
				t.Errorf("cleanup: %v", err)
			}
		}
	})
	testenv.PurgeRunAudit(t, db, run)
	var agent, user string
	if err := db.Pool.QueryRow(ctx, `SELECT agent_id, user_id FROM runs WHERE id=$1`, run).Scan(&agent, &user); err != nil {
		t.Fatal(err)
	}
	mkCall := func(status, executor string) string {
		id := "tc_" + uuid.NewString()
		if _, err := db.Pool.Exec(ctx, `INSERT INTO tool_calls (id, run_id, step_index, tool_definition_id, args_refs, status, executor) VALUES ($1,$2,1,$3,'{}',$4,$5)`,
			id, run, defID, status, executor); err != nil {
			t.Fatal(err)
		}
		return id
	}
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	caps := &capability.Service{Key: priv, Redis: rdb}
	tok, _, err := caps.Mint(capability.Claims{RunID: run, AgentID: agent, UserID: user, MaxToolCalls: 5})
	if err != nil {
		t.Fatal(err)
	}
	vs, err := values.New(db, testenv.S3Bucket(t, "warden-values"), "AfoYs3g1gdlE9xbodCKGLEmPZtly18xlSFkEhtnyD4M=")
	if err != nil {
		t.Fatal(err)
	}
	x := &pipeline.ToolExecutor{DB: db, Values: vs, Caps: caps,
		Output: func(string) (registry.OutputLabel, bool) {
			return registry.OutputLabel{Integrity: "untrusted", Confidentiality: "internal", Readers: []string{"$user"}}, true
		}}
	tc := &ToolCalls{Admin: &ToolsAdmin{DB: db}, Results: x}
	mux := http.NewServeMux()
	tc.Register(mux, func(h http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			h.ServeHTTP(w, r.WithContext(auth.WithCaller(r.Context(), r.Header.Get("X-Test-Caller"))))
		})
	})
	do := func(caller, id, token, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("POST", "/v1/toolcalls/"+id+"/result", strings.NewReader(body))
		req.Header.Set("X-Test-Caller", caller)
		if token != "" {
			req.Header.Set(CapabilityHeader, "Capability "+token)
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}
	ext := mkCall("decided", "external")
	body := `{"content":"hello","is_error":false}`
	if rec := do("cli", ext, tok, body); rec.Code != 403 {
		t.Fatalf("caller gate: %d", rec.Code)
	}
	if rec := do("api", ext, tok, `{"content":"x","label":"trusted"}`); rec.Code != 400 {
		t.Fatalf("unknown field: %d", rec.Code)
	}
	if rec := do("api", ext, tok, strings.Repeat("x", maxToolCallBody+10)); rec.Code != 400 {
		t.Fatalf("oversized: %d", rec.Code)
	}
	if rec := do("api", "tc_missing", tok, body); rec.Code != 404 {
		t.Fatalf("unknown call: %d", rec.Code)
	}
	if rec := do("api", ext, "garbage", body); rec.Code != 403 || !strings.Contains(rec.Body.String(), "CAPABILITY_INVALID") {
		t.Fatalf("bad token: %d %s", rec.Code, rec.Body)
	}
	// chunk_ids: no content or is_error alongside, at most 20, and only for rag.search.
	ids := `"` + strings.Repeat(`c","`, 20) + `c"`
	for name, b := range map[string]string{"content": `{"chunk_ids":["c"],"content":"x"}`, "is_error": `{"chunk_ids":[],"is_error":true}`, "too many": `{"chunk_ids":[` + ids + `]}`} {
		if rec := do("api", ext, tok, b); rec.Code != 400 || !strings.Contains(rec.Body.String(), "BAD_REQUEST") {
			t.Fatalf("chunk_ids with %s: %d %s", name, rec.Code, rec.Body)
		}
	}
	if rec := do("api", ext, tok, `{"chunk_ids":["c"]}`); rec.Code != 400 || !strings.Contains(rec.Body.String(), "CHUNKS_NOT_ALLOWED") {
		t.Fatalf("chunk_ids on another tool: %d %s", rec.Code, rec.Body)
	}
	rec := do("api", ext, tok, body)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"status":"succeeded"`) || strings.Contains(rec.Body.String(), "hello") {
		t.Fatalf("result: %d %s", rec.Code, rec.Body)
	}
	if rec := do("api", ext, tok, body); rec.Code != 409 {
		t.Fatalf("second result: %d", rec.Code)
	}
	for name, status := range map[string]string{"blocked": "blocked", "pending": "pending_approval", "done": "succeeded"} {
		if rec := do("api", mkCall(status, "external"), tok, body); rec.Code != 409 {
			t.Fatalf("%s call result: %d", name, rec.Code)
		}
	}
	if rec := do("api", mkCall("decided", "sandbox"), tok, body); rec.Code != 409 {
		t.Fatalf("sandbox call result: %d", rec.Code)
	}
	if rec := do("api", ext, "", body); rec.Code != 403 && rec.Code != 409 {
		t.Fatalf("no token: %d", rec.Code)
	}
}
