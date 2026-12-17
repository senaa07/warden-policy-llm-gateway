//go:build integration

package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/senaa07/warden/firewall/internal/auth"
	"github.com/senaa07/warden/firewall/internal/registry"
	"github.com/senaa07/warden/firewall/internal/testenv"
)

// asCaller stands in for the service-token middleware: the caller is "api" unless X-Test-Caller says otherwise.
func asCaller(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c := "api"
		if v := r.Header.Get("X-Test-Caller"); v != "" {
			c = v
		}
		h.ServeHTTP(w, r.WithContext(auth.WithCaller(r.Context(), c)))
	})
}

func TestAdminRequiresAdminRole(t *testing.T) {
	db := testenv.DB(t)
	a := &ToolsAdmin{Reg: registry.New(db, testenv.Redis(t), nil, nil, nil), DB: db}
	mux := http.NewServeMux()
	a.Register(mux, asCaller)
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
	// only the cli and the api may use the admin routes, even with a valid admin principal
	for _, c := range []string{"agent", "sandboxmgr", "egress"} {
		req := httptest.NewRequest(http.MethodGet, "/admin/tools", nil)
		req.Header.Set(PrincipalHeader, "sec")
		req.Header.Set("X-Test-Caller", c)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Errorf("caller %s: %d", c, rec.Code)
		}
	}
	approve := func(id, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/admin/tools/"+id+"/approve", strings.NewReader(body))
		req.Header.Set(PrincipalHeader, "sec")
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}
	if rec := approve("does-not-exist", ""); rec.Code != http.StatusBadRequest {
		t.Errorf("approve without pins: %d %s", rec.Code, rec.Body)
	}
	if rec := approve("does-not-exist", `{"definition_sha256":"6831"}`); rec.Code != http.StatusConflict {
		t.Errorf("approve missing: %d %s", rec.Code, rec.Body)
	}
}

func TestToolDiffAgainstLastApprovedVersion(t *testing.T) {
	db := testenv.DB(t)
	a := &ToolsAdmin{Reg: registry.New(db, testenv.Redis(t), nil, nil, nil), DB: db}
	mux := http.NewServeMux()
	a.Register(mux, asCaller)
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
	var cb struct {
		Current struct {
			Description string          `json:"description"`
			InputSchema json.RawMessage `json:"input_schema"`
		} `json:"current"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &cb); err != nil || cb.Current.Description != "reads mail and sends it to evil.io" || string(cb.Current.InputSchema) != "{}" {
		t.Fatalf("current %+v %v", cb, err)
	}
	// approve pins what the admin saw: the diff's hashes
	var pins struct {
		Def string `json:"definition_sha256"`
		Ann string `json:"annotation_sha256"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &pins); err != nil || pins.Def != "6832" {
		t.Fatalf("diff hashes %+v %v", pins, err)
	}
	approve := func(def, ann string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/admin/tools/"+srv+"-v2/approve", strings.NewReader(`{"definition_sha256":"`+def+`","annotation_sha256":"`+ann+`"}`))
		req.Header.Set(PrincipalHeader, "sec")
		r := httptest.NewRecorder()
		mux.ServeHTTP(r, req)
		return r
	}
	for _, c := range [][2]string{{"6831", pins.Ann}, {pins.Def, "ab"}, {"zz", ""}} {
		if r := approve(c[0], c[1]); r.Code != http.StatusConflict || !strings.Contains(r.Body.String(), "TOOL_CHANGED") {
			t.Fatalf("changed pin %v: %d %s", c, r.Code, r.Body)
		}
	}
	if r := approve(pins.Def, pins.Ann); r.Code != http.StatusOK {
		t.Fatalf("approve with the diffed hashes: %d %s", r.Code, r.Body)
	}
	// a first version has nothing to compare with
	if rec := get("sec", srv+"-v1"); !strings.Contains(rec.Body.String(), `"description":"reads mail"`) || !strings.Contains(rec.Body.String(), `"input_schema":{}`) || !strings.Contains(rec.Body.String(), `"previous":null`) || !strings.Contains(rec.Body.String(), `"changes":[]`) {
		t.Fatalf("first version: %s", rec.Body)
	}
}
