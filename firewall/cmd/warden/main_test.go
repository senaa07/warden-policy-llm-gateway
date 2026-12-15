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
	env := map[string]string{"WARDEN_SERVICE_SECRET": secret}
	if srv != nil {
		env["FIREWALL_URL"] = srv.URL
	}
	var o, e bytes.Buffer
	code = run(args, &o, &e, func(k string) string { return env[k] }, http.DefaultClient)
	return code, o.String(), e.String()
}

func TestUsageErrors(t *testing.T) {
	for _, args := range [][]string{
		{}, {"bogus"}, {"tools"}, {"tools", "nope"}, {"tools", "approve"}, {"approvals", "decide", "a1", "maybe"},
		{"approvals", "decide", "a1"}, {"agents", "revoke"}, {"audit", "verify", "extra"}, {"--as"}, {"policy", "activate"},
	} {
		if code, _, _ := cli(t, nil, args...); code != exitUsage {
			t.Errorf("%v: exit %d, want %d", args, code, exitUsage)
		}
	}
}

func TestAdminCommandNeedsPrincipal(t *testing.T) {
	srv, got := fakeFirewall(t, 200, `{"tools":[]}`)
	code, _, errOut := cli(t, srv, "tools", "list")
	if code != exitUsage || !strings.Contains(errOut, "--as") || got.method != "" {
		t.Fatalf("exit %d err %q request %+v", code, errOut, got)
	}
}

func TestMissingSecretIsConfigError(t *testing.T) {
	var o, e bytes.Buffer
	code := run([]string{"--as", "sec", "tools", "list"}, &o, &e, func(string) string { return "" }, http.DefaultClient)
	if code != exitConfig {
		t.Fatalf("exit %d: %s", code, e.String())
	}
}

func TestUnreachableFirewallIsConfigError(t *testing.T) {
	srv, _ := fakeFirewall(t, 200, `{}`)
	srv.Close()
	if code, _, _ := cli(t, srv, "--as", "sec", "tools", "list"); code != exitConfig {
		t.Fatalf("exit %d", code)
	}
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
	// approve --all approves exactly the pending definitions
	var approved []string
	mux := http.NewServeMux()
	mux.HandleFunc("GET /admin/tools", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"tools":[{"id":"a","status":"approved"},{"id":"b","status":"pending_review"},{"id":"c","status":"quarantined"},{"id":"d","status":"pending_review"}]}`)
	})
	mux.HandleFunc("POST /admin/tools/{id}/approve", func(w http.ResponseWriter, r *http.Request) {
		approved = append(approved, r.PathValue("id"))
		_, _ = io.WriteString(w, `{"status":"approved"}`)
	})
	s2 := httptest.NewServer(mux)
	defer s2.Close()
	if code, _, _ = cli(t, s2, "--as", "sec", "tools", "approve", "--all"); code != 0 || strings.Join(approved, ",") != "b,d" {
		t.Fatalf("approve --all: %d %v", code, approved)
	}
	srv, got = fakeFirewall(t, 200, `{"status":"approved"}`)
	if code, _, _ = cli(t, srv, "tools", "approve", "tdef_9", "--as", "sec"); code != 0 || got.path != "/admin/tools/tdef_9/approve" {
		t.Fatalf("approve one: %d %+v", code, got)
	}
}

func TestAPIErrorIsExit1WithCode(t *testing.T) {
	srv, _ := fakeFirewall(t, 403, `{"code":"ADMIN_REQUIRED","message":"principal is not an admin"}`)
	code, _, errOut := cli(t, srv, "--as", "priya", "tools", "list")
	if code != exitFailed || !strings.Contains(errOut, "ADMIN_REQUIRED") {
		t.Fatalf("exit %d %q", code, errOut)
	}
}

func TestApprovals(t *testing.T) {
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
}

func TestAgentsRevoke(t *testing.T) {
	srv, got := fakeFirewall(t, 200, `{"revoked_jtis":2,"runs":["r1"]}`)
	if code, _, _ := cli(t, srv, "--as", "sec", "agents", "revoke", "agent:ops-assistant"); code != 0 || got.method != "POST" || got.path != "/admin/agents/agent:ops-assistant/revoke" {
		t.Fatalf("revoke: %d %+v", code, got)
	}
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

func TestPolicyActivateSendsBundleAndRego(t *testing.T) {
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
}

func TestPolicyTestRunsRepoRego(t *testing.T) {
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
}

func TestEnvLayering(t *testing.T) {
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
}
