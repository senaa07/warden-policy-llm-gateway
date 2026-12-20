//go:build integration

package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/senaa07/warden/firewall/internal/policy"
	"github.com/senaa07/warden/firewall/internal/registry"
	"github.com/senaa07/warden/firewall/internal/testenv"
)

// The activate endpoint switches the bundle in one transaction, maps failures to typed codes and refuses labels-off outside eval agents.
func TestPolicyActivate(t *testing.T) {
	t.Run("activates and audits in one transaction", func(t *testing.T) {
		db := testenv.DB(t)
		rdb := testenv.Redis(t)
		yamlB, err := os.ReadFile("../../../policies/bundles/ops-assistant.yaml")
		if err != nil {
			t.Fatal(err)
		}
		rego, err := os.ReadFile("../../../policies/rego/toolcall.rego")
		if err != nil {
			t.Fatal(err)
		}
		name := "t2api-" + strings.ReplaceAll(t.Name(), "/", "-")
		agentID := "agent:" + name
		for _, q := range []string{
			`INSERT INTO principals (id, kind, name) VALUES ('` + agentID + `','agent','x')`,
			`INSERT INTO agents (id, owner_id, purpose, policy_bundle_id, gateway_key_alias) VALUES ('` + agentID + `','sec','t','bundle:none','none')`,
		} {
			if _, err := db.Pool.Exec(t.Context(), q); err != nil {
				t.Fatal(err)
			}
		}
		t.Cleanup(func() {
			for _, q := range []string{`DELETE FROM agents WHERE id='` + agentID + `'`, `DELETE FROM policy_bundles WHERE name='` + name + `'`, `DELETE FROM principals WHERE id='` + agentID + `'`} {
				if _, err := db.Pool.Exec(context.Background(), q); err != nil {
					t.Errorf("cleanup: %v", err)
				}
			}
		})

		live := &policy.Holder{}
		admin := &ToolsAdmin{Reg: registry.New(db, rdb, nil, nil, nil), DB: db}
		pa := &PolicyAdmin{Admin: admin, Act: &policy.Activator{DB: db, Objects: testenv.S3(t)}, Live: live, LiveName: name}
		mux := http.NewServeMux()
		pa.Register(mux, asCaller)

		post := func(principal, bundleName, y, r string) *httptest.ResponseRecorder {
			body, _ := json.Marshal(map[string]any{"yaml": y, "rego": map[string]string{"toolcall.rego": r}})
			req := httptest.NewRequest(http.MethodPost, "/admin/policy/"+bundleName+"/activate", strings.NewReader(string(body)))
			if principal != "" {
				req.Header.Set(PrincipalHeader, principal)
			}
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)
			return rec
		}
		y := strings.Replace(string(yamlB), "agent: ops-assistant", "agent: "+name, 1)

		if rec := post("priya", name, y, string(rego)); rec.Code != http.StatusForbidden {
			t.Fatalf("non-admin: %d", rec.Code)
		}
		if rec := post("sec", name, y, string(rego)); rec.Code != http.StatusOK {
			t.Fatalf("activate: %d %s", rec.Code, rec.Body)
		}
		if live.Current() == nil {
			t.Fatal("engine not swapped in")
		}
		before := live.Current()
		// A syntax error is rejected and the previous bundle (and live engine) stay in place.
		ver := regexp.MustCompile(`(?m)^version: (\S+)`).FindStringSubmatch(y)[1]
		y2 := strings.Replace(y, "version: "+ver, "version: 99.0.0", 1)
		if rec := post("sec", name, y2, "package warden.toolcall\nbroken {"); rec.Code != http.StatusBadRequest {
			t.Fatalf("bad rego: %d %s", rec.Code, rec.Body)
		}
		if live.Current() != before {
			t.Fatal("live engine changed after a rejected bundle")
		}
		var status, ptr string
		if err := db.Pool.QueryRow(t.Context(), `SELECT status::text FROM policy_bundles WHERE name=$1 AND version=$2`, name, ver).Scan(&status); err != nil || status != "active" {
			t.Fatalf("status %q %v", status, err)
		}
		if err := db.Pool.QueryRow(t.Context(), `SELECT policy_bundle_id FROM agents WHERE id=$1`, agentID).Scan(&ptr); err != nil || ptr != "bundle:"+name+":"+ver {
			t.Fatalf("pointer %q %v", ptr, err)
		}
		if rec := post("sec", "other", y, string(rego)); rec.Code != http.StatusBadRequest {
			t.Fatalf("name mismatch: %d", rec.Code)
		}

		// Re-activating a stored version needs no body beyond {"version"}; an unknown one is 404.
		byVersion := func(principal, v string) *httptest.ResponseRecorder {
			req := httptest.NewRequest(http.MethodPost, "/admin/policy/"+name+"/activate", strings.NewReader(`{"version":"`+v+`"}`))
			req.Header.Set(PrincipalHeader, principal)
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)
			return rec
		}
		if rec := byVersion("priya", ver); rec.Code != http.StatusForbidden {
			t.Fatalf("non-admin by version: %d", rec.Code)
		}
		if rec := byVersion("sec", "9.9.9"); rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), "POLICY_VERSION_NOT_FOUND") {
			t.Fatalf("unknown version: %d %s", rec.Code, rec.Body)
		}
		if rec := byVersion("sec", ver); rec.Code != http.StatusOK {
			t.Fatalf("re-activate: %d %s", rec.Code, rec.Body)
		}
		// every activation leaves a firewall-side security event: who, which bundle, from -> to
		t.Cleanup(func() {
			if _, err := db.Pool.Exec(context.Background(), `DELETE FROM security_events WHERE kind='policy_activated' AND details->>'name'=$1`, name); err != nil {
				t.Errorf("cleanup: %v", err)
			}
		})
		var n int
		if err := db.Pool.QueryRow(t.Context(), `SELECT count(*) FROM security_events WHERE kind='policy_activated' AND details->>'name'=$1 AND details->>'by'='sec' AND details->>'to'=$2 AND details->>'from'=$2`, name, ver).Scan(&n); err != nil || n != 1 {
			t.Fatalf("re-activation event count %d %v", n, err)
		}
		// a caller that is neither cli nor api is refused whatever the principal
		req := httptest.NewRequest(http.MethodPost, "/admin/policy/"+name+"/activate", strings.NewReader(`{"version":"`+ver+`"}`))
		req.Header.Set(PrincipalHeader, "sec")
		req.Header.Set("X-Test-Caller", "sandboxmgr")
		if rec := httptest.NewRecorder(); func() int { mux.ServeHTTP(rec, req); return rec.Code }() != http.StatusForbidden {
			t.Fatalf("wrong caller: %d", rec.Code)
		}
	})

	t.Run("error codes", func(t *testing.T) {
		db := testenv.DB(t)
		yamlB, err := os.ReadFile("../../../policies/bundles/ops-assistant.yaml")
		if err != nil {
			t.Fatal(err)
		}
		rego, err := os.ReadFile("../../../policies/rego/toolcall.rego")
		if err != nil {
			t.Fatal(err)
		}
		pa := &PolicyAdmin{Admin: &ToolsAdmin{Reg: registry.New(db, testenv.Redis(t), nil, nil, nil), DB: db},
			Act: &policy.Activator{DB: db, Objects: testenv.S3(t)}, Live: &policy.Holder{}, LiveName: "x"}
		mux := http.NewServeMux()
		pa.Register(mux, asCaller)
		do := func(body string) *httptest.ResponseRecorder {
			req := httptest.NewRequest(http.MethodPost, "/admin/policy/no-such-agent/activate", strings.NewReader(body))
			req.Header.Set(PrincipalHeader, "sec")
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)
			return rec
		}
		good, _ := json.Marshal(map[string]any{
			"yaml": strings.Replace(string(yamlB), "agent: ops-assistant", "agent: no-such-agent", 1),
			"rego": map[string]string{"toolcall.rego": string(rego)},
		})
		if rec := do(string(good)); rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), "AGENT_NOT_FOUND") {
			t.Fatalf("unknown agent: %d %s", rec.Code, rec.Body)
		}
		if rec := do(strings.Repeat("x", maxBundleBody+10)); rec.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("too large: %d", rec.Code)
		}
	})

	t.Run("labels off only for eval agents", func(t *testing.T) {
		db := testenv.DB(t)
		yamlB, _ := os.ReadFile("../../../policies/bundles/ops-assistant.yaml")
		rego, _ := os.ReadFile("../../../policies/rego/toolcall.rego")
		pa := &PolicyAdmin{Admin: &ToolsAdmin{Reg: registry.New(db, testenv.Redis(t), nil, nil, nil), DB: db},
			Act: &policy.Activator{DB: db, Objects: testenv.S3(t)}, Live: &policy.Holder{}, LiveName: "x"}
		mux := http.NewServeMux()
		pa.Register(mux, asCaller)
		post := func(name string) *httptest.ResponseRecorder {
			y := strings.Replace(string(yamlB), "agent: ops-assistant", "agent: "+name, 1) + "labels:\n  enabled: false\n"
			body, _ := json.Marshal(map[string]any{"yaml": y, "rego": map[string]string{"toolcall.rego": string(rego)}})
			req := httptest.NewRequest(http.MethodPost, "/admin/policy/"+name+"/activate", strings.NewReader(string(body)))
			req.Header.Set(PrincipalHeader, "sec")
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)
			return rec
		}
		// ops-assistant is a real agent: refused before anything is stored.
		rec := post("ops-assistant")
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "LABELS_OFF_FORBIDDEN") {
			t.Fatalf("real agent: %d %s", rec.Code, rec.Body)
		}
		var n int
		if err := db.Pool.QueryRow(t.Context(), `SELECT count(*) FROM policy_bundles WHERE name='ops-assistant' AND data_json ? 'labels'`).Scan(&n); err != nil || n != 0 {
			t.Fatalf("a refused bundle was stored: %d %v", n, err)
		}
	})

	t.Run("unknown resource group is 422 with its own code", func(t *testing.T) {
		db := testenv.DB(t)
		yamlB, _ := os.ReadFile("../../../policies/bundles/ops-assistant.yaml")
		rego, _ := os.ReadFile("../../../policies/rego/toolcall.rego")
		pa := &PolicyAdmin{Admin: &ToolsAdmin{Reg: registry.New(db, testenv.Redis(t), nil, nil, nil), DB: db},
			Act: &policy.Activator{DB: db, Objects: testenv.S3(t)}, Live: &policy.Holder{}, LiveName: "x"}
		mux := http.NewServeMux()
		pa.Register(mux, asCaller)
		y := strings.Replace(string(yamlB), "general: [group:all-staff]", "general: [group:no-such-group]", 1)
		body, _ := json.Marshal(map[string]any{"yaml": y, "rego": map[string]string{"toolcall.rego": string(rego)}})
		req := httptest.NewRequest(http.MethodPost, "/admin/policy/ops-assistant/activate", strings.NewReader(string(body)))
		req.Header.Set(PrincipalHeader, "sec")
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnprocessableEntity || !strings.Contains(rec.Body.String(), "POLICY_UNKNOWN_GROUP") {
			t.Fatalf("unknown group: %d %s", rec.Code, rec.Body)
		}
	})
}
