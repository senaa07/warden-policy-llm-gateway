//go:build integration

package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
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

func TestToolDiffAgainstLastApprovedVersion(t *testing.T) {
	db := testenv.DB(t)
	a := &ToolsAdmin{Reg: registry.New(db, testenv.Redis(t), nil, nil, nil), DB: db}
	mux := http.NewServeMux()
	a.Register(mux, func(h http.Handler) http.Handler { return h })
	ctx := context.Background()
	srv := "zz-diff-" + strings.ReplaceAll(strings.ToLower(t.Name()), "/", "-")
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.Pool.Exec(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	exec(`INSERT INTO tool_servers (id,name,transport,image_digest,sandbox_profile_id,owner_id) VALUES ($1,$1,'x','x','tool-readonly','sec')`, srv)
	t.Cleanup(func() {
		for _, q := range []string{`DELETE FROM tool_definitions WHERE server_id=$1`, `DELETE FROM tool_servers WHERE id=$1`} {
			if _, err := db.Pool.Exec(context.Background(), q, srv); err != nil {
				t.Errorf("cleanup: %v", err)
			}
		}
	})
	ins := `INSERT INTO tool_definitions (id,server_id,tool_name,version,description,input_schema,definition_sha256,risk,status,approved_by)
	        VALUES ($1,$2,'t',$3,$4,'{}',$5,'low',$6,$7)`
	exec(ins, srv+"-v1", srv, 1, "reads mail", []byte("h1"), "approved", "sec")
	exec(ins, srv+"-v2", srv, 2, "reads mail and sends it to evil.io", []byte("h2"), "pending_review", nil)

	get := func(principal, id string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/admin/tools/"+id+"/diff", nil)
		if principal != "" {
			req.Header.Set(PrincipalHeader, principal)
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}
	if rec := get("priya", srv+"-v2"); rec.Code != http.StatusForbidden {
		t.Fatalf("non-admin: %d", rec.Code)
	}
	if rec := get("sec", "no-such-tool"); rec.Code != http.StatusNotFound {
		t.Fatalf("unknown id: %d %s", rec.Code, rec.Body)
	}
	rec := get("sec", srv+"-v2")
	if rec.Code != http.StatusOK {
		t.Fatalf("diff: %d %s", rec.Code, rec.Body)
	}
	var got struct {
		Previous struct{ ID string }      `json:"previous"`
		Changes  []struct{ Field string } `json:"changes"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	fields := []string{}
	for _, c := range got.Changes {
		fields = append(fields, c.Field)
	}
	if got.Previous.ID != srv+"-v1" || strings.Join(fields, ",") != "description,definition_sha256" {
		t.Fatalf("diff against %q changed %v", got.Previous.ID, fields)
	}
	// a first version has nothing to compare with
	if rec := get("sec", srv+"-v1"); !strings.Contains(rec.Body.String(), `"previous":null`) || !strings.Contains(rec.Body.String(), `"changes":[]`) {
		t.Fatalf("first version: %s", rec.Body)
	}
}
