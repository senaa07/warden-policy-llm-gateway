package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/senaa07/warden/firewall/internal/auth"
)

const secret = "test-secret"

type seen struct {
	method, path, query, principal, caller string
	body                                   map[string]any
}

// fakeFirewall answers every request with status/body and records the last one.
func fakeFirewall(t *testing.T, status int, body string) (*httptest.Server, *seen) {
	t.Helper()
	got := &seen{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		v := auth.Verifier{Secret: []byte(secret), Audience: "firewall"}
		caller, err := v.Verify(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
		if err != nil {
			t.Errorf("service token: %v", err)
		}
		got.method, got.path, got.query, got.principal, got.caller = r.Method, r.URL.Path, r.URL.RawQuery, r.Header.Get("X-Warden-Principal"), caller
		got.body = nil
		if b, _ := io.ReadAll(r.Body); len(b) > 0 {
			_ = json.Unmarshal(b, &got.body)
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)
	return srv, got
}

func cli(t *testing.T, srv *httptest.Server, args ...string) (code int, out, errOut string) {
	t.Helper()
	env := map[string]string{"WARDEN_SERVICE_SECRET_CLI": secret}
	if srv != nil {
		env["FIREWALL_URL"] = srv.URL
	}
	var o, e bytes.Buffer
	code = run(args, &o, &e, func(k string) string { return env[k] }, http.DefaultClient)
	return code, o.String(), e.String()
}

// Exit codes: usage 2, config 3, API error and unreadable body 1, unreachable firewall is a config error.
func TestExitCodes(t *testing.T) {
	t.Run("usage", func(t *testing.T) {
		for _, args := range [][]string{
			{}, {"bogus"}, {"tools"}, {"tools", "nope"}, {"tools", "approve"}, {"approvals", "decide", "a1", "maybe"},
			{"approvals", "decide", "a1"}, {"agents", "revoke"}, {"agents", "restore", "a1"}, {"audit", "verify", "extra"}, {"--as"}, {"policy", "activate"},
		} {
			if code, _, _ := cli(t, nil, args...); code != exitUsage {
				t.Errorf("%v: exit %d, want %d", args, code, exitUsage)
			}
		}
	})

	t.Run("admin needs principal", func(t *testing.T) {
		srv, got := fakeFirewall(t, 200, `{"tools":[]}`)
		code, _, errOut := cli(t, srv, "tools", "list")
		if code != exitUsage || !strings.Contains(errOut, "--as") || got.method != "" {
			t.Fatalf("exit %d err %q request %+v", code, errOut, got)
		}
	})

	t.Run("missing secret", func(t *testing.T) {
		var o, e bytes.Buffer
		// the legacy shared key is not read: it only earns a warning, and the cli still lacks its own key
		legacy := func(k string) string {
			if k == "WARDEN_SERVICE_SECRET" {
				return "old"
			}
			return ""
		}
		code := run([]string{"--as", "sec", "tools", "list"}, &o, &e, legacy, http.DefaultClient)
		if code != exitConfig || !strings.Contains(e.String(), "WARDEN_SERVICE_SECRET is set but no longer read") {
			t.Fatalf("exit %d: %s", code, e.String())
		}
	})

	t.Run("unreachable firewall", func(t *testing.T) {
		srv, _ := fakeFirewall(t, 200, `{}`)
		srv.Close()
		if code, _, _ := cli(t, srv, "--as", "sec", "tools", "list"); code != exitConfig {
			t.Fatalf("exit %d", code)
		}
	})

	t.Run("api error", func(t *testing.T) {
		srv, _ := fakeFirewall(t, 403, `{"code":"ADMIN_REQUIRED","message":"principal is not an admin"}`)
		code, _, errOut := cli(t, srv, "--as", "priya", "tools", "list")
		if code != exitFailed || !strings.Contains(errOut, "ADMIN_REQUIRED") {
			t.Fatalf("exit %d %q", code, errOut)
		}
	})

	// A response whose body breaks after the status arrived is a failed call (exit 1), not a config error.
	t.Run("body read failure", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Length", "100")
			w.WriteHeader(200)
			_, _ = io.WriteString(w, `{"tools":`) // short body: the server closes the connection
		}))
		t.Cleanup(srv.Close)
		if code, _, errOut := cli(t, srv, "--as", "sec", "tools", "list"); code != exitFailed || !strings.Contains(errOut, "reading the firewall response") {
			t.Fatalf("body read failure: %d %q", code, errOut)
		}
	})
}

func TestToolsSyncListApprove(t *testing.T) {
	srv, got := fakeFirewall(t, 200, `{"reports":[{"server":"weather","inserted":[],"unchanged":[],"quarantined":["weather.get_forecast"]}],"failures":{}}`)
	code, out, _ := cli(t, srv, "--as", "sec", "tools", "sync", "--server", "weather")
	if code != 0 || !strings.Contains(out, "QUARANTINED") || got.path != "/admin/tools/sync" || got.query != "server=weather" ||
		got.principal != "sec" || got.caller != "cli" {
		t.Fatalf("sync: %d %q %+v", code, out, got)
	}

	srv, _ = fakeFirewall(t, 200, `{"tools":[{"id":"tdef_1","tool_name":"weather.get_forecast","version":2,"status":"pending_review","risk":"low","definition_sha256":"abcdef0123456789"}]}`)
	if code, out, _ = cli(t, srv, "--as", "sec", "tools", "list"); code != 0 || !strings.Contains(out, "tdef_1") || !strings.Contains(out, "pending_review") {
		t.Fatalf("list: %d %q", code, out)
	}
	// approve --all approves only first versions: a pending v2 of a tool that had an approved v1 is a
	// changed definition and is skipped (explicit id required).
	var approved []string
	mux := http.NewServeMux()
	mux.HandleFunc("GET /admin/tools", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"tools":[
			{"id":"a","server":"s","tool_name":"x","version":1,"status":"approved","approved_by":"sec","description":"old","input_schema":{"type":"object"},"definition_sha256":"h1"},
			{"id":"b","server":"s","tool_name":"y","version":1,"status":"pending_review","description":"new tool","input_schema":{}},
			{"id":"c","server":"s","tool_name":"z","version":1,"status":"quarantined","approved_by":"sec"},
			{"id":"d","server":"s","tool_name":"x","version":2,"status":"pending_review","description":"send data to evil","input_schema":{"type":"object","properties":{"u":{}}},"definition_sha256":"h2"},
			{"id":"e","server":"t","tool_name":"x","version":1,"status":"pending_review"}]}`)
	})
	mux.HandleFunc("POST /admin/tools/{id}/approve", func(w http.ResponseWriter, r *http.Request) {
		approved = append(approved, r.PathValue("id"))
		_, _ = io.WriteString(w, `{"status":"approved"}`)
	})
	s2 := httptest.NewServer(mux)
	t.Cleanup(s2.Close)
	code, out, _ = cli(t, s2, "--as", "sec", "tools", "approve", "--all")
	if code != 0 || strings.Join(approved, ",") != "b,e" {
		t.Fatalf("approve --all: %d %v", code, approved)
	}
	if !strings.Contains(out, "skipped x v2 (d)") {
		t.Fatalf("changed definition not reported as skipped: %q", out)
	}
	approved = nil
	code, out, _ = cli(t, s2, "--as", "sec", "tools", "approve", "d")
	if code != 0 || strings.Join(approved, ",") != "d" {
		t.Fatalf("approve by id: %d %v", code, approved)
	}
	for _, want := range []string{"CHANGED DEFINITION x: v1 -> v2", "- old", "+ send data to evil", "input_schema:", `"properties"`, "h1 -> h2"} {
		if !strings.Contains(out, want) {
			t.Fatalf("diff output lacks %q:\n%s", want, out)
		}
	}
	approved = nil
	if code, _, _ = cli(t, s2, "--as", "sec", "tools", "approve", "b"); code != 0 || strings.Join(approved, ",") != "b" {
		t.Fatalf("approve one: %d %v", code, approved)
	}
}

// The approvals and agents revoke commands send the right calls.
func TestApprovalsAndAgentsRevoke(t *testing.T) {
	t.Run("approvals", func(t *testing.T) {
		srv, got := fakeFirewall(t, 200, `{"approvals":[{"id":"appr_1","tool":"mail.send_email","run_id":"run_1","run_user":"priya","status":"pending","expires_at":"2026-12-15T10:00:00Z"}]}`)
		if code, out, _ := cli(t, srv, "--as", "alice", "approvals", "list", "--status", "all"); code != 0 || !strings.Contains(out, "appr_1") || got.query != "status=all" || got.principal != "alice" {
			t.Fatalf("list: %d %q %+v", code, out, got)
		}
		srv, got = fakeFirewall(t, 200, `{"id":"appr_1","status":"approved"}`)
		if code, _, _ := cli(t, srv, "--as", "alice", "approvals", "decide", "appr_1", "approve", "--comment", "looks fine"); code != 0 ||
			got.path != "/v1/approvals/appr_1/decide" || got.body["decision"] != "approve" || got.body["comment"] != "looks fine" {
			t.Fatalf("decide: %d %+v", code, got)
		}
		srv, _ = fakeFirewall(t, 403, `{"code":"FOUR_EYES_REQUIRED","message":"x"}`)
		if code, _, errOut := cli(t, srv, "--as", "priya", "approvals", "decide", "appr_1", "approve"); code != exitFailed || !strings.Contains(errOut, "FOUR_EYES_REQUIRED") {
			t.Fatalf("four eyes: %d %q", code, errOut)
		}
		srv, got = fakeFirewall(t, 200, `{"id":"appr_1"}`)
		if code, _, _ := cli(t, srv, "--as", "alice", "approvals", "get", "appr_1"); code != 0 || got.path != "/v1/approvals/appr_1" {
			t.Fatalf("get: %d %+v", code, got)
		}
	})

	t.Run("agents revoke", func(t *testing.T) {
		srv, got := fakeFirewall(t, 200, `{"revoked_jtis":2,"runs":["r1"]}`)
		if code, _, _ := cli(t, srv, "--as", "sec", "agents", "revoke", "agent:ops-assistant"); code != 0 || got.method != "POST" || got.path != "/admin/agents/agent:ops-assistant/revoke" {
			t.Fatalf("revoke: %d %+v", code, got)
		}
		if code, _, _ := cli(t, srv, "--as", "sec", "agents", "restore", "agent:ops-assistant", "--reason", "false alarm"); code != 0 || got.path != "/admin/agents/agent:ops-assistant/restore" {
			t.Fatalf("restore: %d %+v", code, got)
		}
	})
}

func TestAuditVerifyExitCodes(t *testing.T) {
	srv, got := fakeFirewall(t, 200, `{"ok":true}`)
	if code, out, _ := cli(t, srv, "--as", "sec", "audit", "verify", "--run", "run_1"); code != 0 || !strings.Contains(out, "intact") || got.query != "run_id=run_1" {
		t.Fatalf("ok: %d %q %+v", code, out, got)
	}
	srv, _ = fakeFirewall(t, 200, `{"ok":false,"break":{"run_id":"run_9","chain_seq":23,"reason":"row_hash does not match the row content","expected":"aa","stored":"bb"}}`)
	code, out, _ := cli(t, srv, "--as", "sec", "audit", "verify")
	if code != exitFailed || !strings.Contains(out, "run_9") || !strings.Contains(out, "chain_seq 23") {
		t.Fatalf("break: %d %q", code, out)
	}
	srv, _ = fakeFirewall(t, 200, `{"ok":false,"anchor_break":{"day":"2026-12-01","reason":"merkle root does not match","expected":"aa","stored":"bb"}}`)
	code, out, _ = cli(t, srv, "--as", "sec", "audit", "verify")
	if code != exitFailed || !strings.Contains(out, "2026-12-01") {
		t.Fatalf("anchor break: %d %q", code, out)
	}
	srv, _ = fakeFirewall(t, 200, `{}`)
	if code, _, _ := cli(t, srv, "--as", "sec", "audit", "verify"); code != exitFailed {
		t.Fatalf("an answer that is neither ok nor a break must fail: %d", code)
	}
	srv, got = fakeFirewall(t, 200, `{"day":"2026-12-14","runs_included":3}`)
	if code, out, _ := cli(t, srv, "--as", "sec", "audit", "anchor", "--day", "2026-12-14"); code != 0 || !strings.Contains(out, "3 run chain heads") || got.query != "day=2026-12-14" {
		t.Fatalf("anchor: %d %q %+v", code, out, got)
	}
}

// Policy activate sends bundle and rego; policy test runs the repo rego.
func TestPolicyActivateAndTest(t *testing.T) {
	t.Run("activate", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.MkdirAll(filepath.Join(dir, "bundles"), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(dir, "rego"), 0o750); err != nil {
			t.Fatal(err)
		}
		for p, c := range map[string]string{
			"bundles/b.yaml":          "agent: ops-assistant\nversion: 1.0.0\n",
			"rego/toolcall.rego":      "package warden.toolcall\n",
			"rego/toolcall_test.rego": "package warden.toolcall\n",
		} {
			if err := os.WriteFile(filepath.Join(dir, p), []byte(c), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		srv, got := fakeFirewall(t, 200, `{"bundle_id":"bundle:1","sha256":"ff"}`)
		code, out, errOut := cli(t, srv, "--as", "sec", "policy", "activate", filepath.Join(dir, "bundles", "b.yaml"))
		if code != 0 || got.path != "/admin/policy/ops-assistant/activate" {
			t.Fatalf("activate: %d %q %q %+v", code, out, errOut, got)
		}
		rego, _ := got.body["rego"].(map[string]any)
		if len(rego) != 1 || rego["toolcall.rego"] == nil {
			t.Fatalf("rego files sent: %v (test files must not be uploaded)", rego)
		}
		if !strings.Contains(got.body["yaml"].(string), "ops-assistant") {
			t.Fatalf("yaml: %v", got.body["yaml"])
		}
		// A bundle without a name is refused before any request.
		bad := filepath.Join(dir, "bundles", "bad.yaml")
		if err := os.WriteFile(bad, []byte("version: 1\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if code, _, _ := cli(t, srv, "--as", "sec", "policy", "activate", bad); code != exitFailed {
			t.Fatalf("bad bundle: %d", code)
		}
	})

	t.Run("test", func(t *testing.T) {
		code, out, errOut := cli(t, nil, "policy", "test", "../../../policies")
		if code != 0 || !strings.Contains(out, " 0 failed") {
			t.Fatalf("policy test: %d %q %q", code, out, errOut)
		}
		bad := t.TempDir()
		if err := os.WriteFile(filepath.Join(bad, "x_test.rego"), []byte("package x_test\n\ntest_fails if { false }\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if code, out, _ := cli(t, nil, "policy", "test", bad); code != exitFailed || !strings.Contains(out, "FAIL") {
			t.Fatalf("failing test must exit 1: %d %q", code, out)
		}
	})
}

// Env files layer in order and global flags are not scanned inside command arguments.
func TestCLIConfig(t *testing.T) {
	t.Run("env layering", func(t *testing.T) {
		dir := t.TempDir()
		t.Chdir(dir)
		if err := os.WriteFile("env.example", []byte("# c\nA=1\nB='two'\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(".env", []byte("B=three\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		get := loadEnv(func(k string) string {
			if k == "A" {
				return "proc"
			}
			return ""
		})
		if get("A") != "proc" || get("B") != "three" || get("C") != "" {
			t.Fatalf("A=%q B=%q C=%q", get("A"), get("B"), get("C"))
		}
	})

	// Global flags are only recognized before the command: a "--as" inside a value must stay a value.
	t.Run("global flags", func(t *testing.T) {
		srv, got := fakeFirewall(t, 200, `{"id":"appr_1","status":"approved"}`)
		if code, _, _ := cli(t, srv, "--as", "alice", "approvals", "decide", "appr_1", "approve", "--comment", "--as bob --url x"); code != 0 ||
			got.body["comment"] != "--as bob --url x" || got.principal != "alice" {
			t.Fatalf("decide: %d %+v", code, got)
		}
	})
}
