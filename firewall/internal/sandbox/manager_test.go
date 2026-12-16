package sandbox

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/docker/docker/api/types/container"

	"github.com/senaa07/warden/firewall/internal/auth"
)

var secret = []byte("test-secret-test-secret-test-secret")

func newServer(t *testing.T, allowRunc bool) (*httptest.Server, *fakeDocker, *fakeStore) {
	t.Helper()
	d, s := newFakeDocker(), newFakeStore()
	m := &Manager{Docker: d, Store: s, AllowRunc: allowRunc}
	mux := http.NewServeMux()
	(&API{M: m}).Register(mux, auth.Verifier{Secret: secret, Audience: "sandboxmgr"}.Middleware)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, d, s
}

func call(t *testing.T, srv *httptest.Server, caller, method, path, body string) (int, map[string]any) {
	t.Helper()
	tok, err := auth.Mint(secret, caller, "sandboxmgr", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest(method, srv.URL+path, bytes.NewBufferString(body))
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func create(t *testing.T, srv *httptest.Server, run, server string) (int, map[string]any) {
	return call(t, srv, "firewall", "POST", "/v1/sandboxes", `{"run_id":"`+run+`","server":"`+server+`"}`)
}

func TestHostConfigReadonly(t *testing.T) {
	hc := HostConfig(Profile{ID: "tool-readonly", Runtime: "runsc", CPUMillicores: 500, MemoryMB: 256, PidsLimit: 64, ReadonlyRootfs: true})
	want := map[string]any{
		"ReadonlyRootfs": true, "CapDrop": []string{"ALL"}, "SecurityOpt": []string{"no-new-privileges"},
		"Privileged": false, "Runtime": "runsc", "NanoCpus": int64(500000000), "Memory": int64(268435456),
		"PidsLimit": int64(64), "Tmpfs": map[string]string{"/tmp": "size=64m,noexec,nosuid"},
	}
	for k, v := range want {
		if !reflect.DeepEqual(hc[k], v) {
			t.Errorf("%s = %#v, want %#v", k, hc[k], v)
		}
	}
	for _, k := range []string{"Binds", "Mounts", "Devices", "VolumesFrom"} {
		if _, ok := hc[k]; ok {
			t.Errorf("HostConfig must not set %s", k)
		}
	}
	// The JSON must be a valid Docker HostConfig.
	raw, _ := json.Marshal(hc)
	var sdk container.HostConfig
	if err := json.Unmarshal(raw, &sdk); err != nil {
		t.Fatal(err)
	}
	if sdk.Runtime != "runsc" || sdk.PidsLimit == nil || *sdk.PidsLimit != 64 || !sdk.ReadonlyRootfs || sdk.Privileged {
		t.Errorf("round trip lost hardening: %+v", sdk)
	}
}

func TestRuntimeRefusedWithoutDevFlag(t *testing.T) {
	m := &Manager{Docker: newFakeDocker(), Store: newFakeStore()}
	if _, e := m.Runtime(t.Context(), Profile{ID: "p", Runtime: "runc"}); e == nil || e.Code != CodeRuntimeRefused {
		t.Fatalf("want RUNTIME_REFUSED, got %v", e)
	}
	m.AllowRunc = true
	if rt, e := m.Runtime(t.Context(), Profile{ID: "p", Runtime: "runc"}); e != nil || rt != "runc" {
		t.Fatalf("dev flag: rt=%q err=%v", rt, e)
	}
}

func TestRuntimeRefusedWhenRunscMissing(t *testing.T) {
	srv, d, _ := newServer(t, false)
	d.runtimes = []string{"runc"}
	code, body := create(t, srv, "r1", "weather")
	if code != 503 || body["code"] != CodeRuntimeRefused {
		t.Fatalf("got %d %v", code, body)
	}
	if d.creates != 0 {
		t.Fatal("container created without runsc")
	}
}

func TestCallerMustBeFirewall(t *testing.T) {
	srv, _, _ := newServer(t, false)
	code, body := call(t, srv, "api", "POST", "/v1/sandboxes", `{"run_id":"r","server":"weather"}`)
	if code != 401 || body["code"] != "UNAUTHENTICATED" {
		t.Fatalf("got %d %v", code, body)
	}
}

func TestUnpinnedImageRefused(t *testing.T) {
	srv, d, _ := newServer(t, false)
	d.images = map[string]bool{}
	code, body := create(t, srv, "r1", "weather")
	if code != 409 || body["code"] != CodeImageNotPinned {
		t.Fatalf("got %d %v", code, body)
	}
	if d.creates != 0 || d.pulls != 0 {
		t.Fatalf("creates=%d pulls=%d, want 0", d.creates, d.pulls)
	}
}

func TestUnknownServer(t *testing.T) {
	srv, _, _ := newServer(t, false)
	if code, body := create(t, srv, "r1", "nope"); code != 404 || body["code"] != CodeUnknownServer {
		t.Fatalf("got %d %v", code, body)
	}
}

func TestExtraFlagsRejected(t *testing.T) {
	srv, d, _ := newServer(t, false)
	code, _ := call(t, srv, "firewall", "POST", "/v1/sandboxes", `{"run_id":"r","server":"weather","privileged":true}`)
	if code != 400 || d.creates != 0 {
		t.Fatalf("code=%d creates=%d", code, d.creates)
	}
}

func TestDistinctNetworksPerRun(t *testing.T) {
	srv, d, _ := newServer(t, false)
	_, a := create(t, srv, "run-a", "weather")
	_, b := create(t, srv, "run-b", "weather")
	if a["sandbox_id"] == b["sandbox_id"] {
		t.Fatal("same sandbox for two runs")
	}
	if NetworkName("run-a", "weather") == NetworkName("run-b", "weather") {
		t.Fatal("same network name")
	}
	if len(d.networks) != 2 || len(d.sandboxes()) != 2 {
		t.Fatalf("networks=%d sandboxes=%d", len(d.networks), len(d.sandboxes()))
	}
	// Sandbox containers sit only on their own run network (plus firewall and mock-backend peers).
	for _, id := range d.sandboxes() {
		c := d.containers[id]
		if len(c.Nets) != 1 {
			t.Errorf("sandbox on %d networks", len(c.Nets))
		}
		if c.Spec.User != ToolUser || !reflect.DeepEqual(c.Spec.Cmd, []string{"serve", "weather"}) {
			t.Errorf("spec: %+v", c.Spec)
		}
		if c.Spec.HostConfig["Privileged"] != false {
			t.Error("privileged")
		}
	}
}

func TestCreateIdempotentPerRunServer(t *testing.T) {
	srv, d, _ := newServer(t, false)
	_, a := create(t, srv, "r1", "weather")
	_, b := create(t, srv, "r1", "weather")
	if a["sandbox_id"] != b["sandbox_id"] || d.creates != 1 {
		t.Fatalf("a=%v b=%v creates=%d", a, b, d.creates)
	}
	if a["endpoint"] != "http://tool-weather:8200/mcp" || a["runtime"] != "runsc" {
		t.Fatalf("body %v", a)
	}
}

func TestDeleteRunRemovesAll(t *testing.T) {
	srv, d, s := newServer(t, false)
	create(t, srv, "r1", "weather")
	create(t, srv, "r1", "docs")
	create(t, srv, "r2", "weather")
	if code, _ := call(t, srv, "firewall", "DELETE", "/v1/runs/r1", ""); code != 204 {
		t.Fatalf("code %d", code)
	}
	if len(d.sandboxes()) != 1 || len(d.networks) != 1 {
		t.Fatalf("sandboxes=%v networks=%d", d.sandboxes(), len(d.networks))
	}
	if _, ok := d.networks[NetworkName("r2", "weather")]; !ok {
		t.Fatal("r2 network removed")
	}
	if open, _ := s.OpenByRun(t.Context(), "r1"); len(open) != 0 {
		t.Fatal("r1 rows still open")
	}
}

func TestEgressSandboxEnvAndPeers(t *testing.T) {
	srv, d, s := newServer(t, false)
	info := s.servers["weather"]
	info.Profile.ID = "tool-egress"
	s.servers["weather"] = info
	create(t, srv, "r1", "weather")
	var c *fakeCtr
	for _, id := range d.sandboxes() {
		c = d.containers[id]
	}
	env := strings.Join(c.Spec.Env, "\n")
	for _, w := range []string{"WARDEN_SANDBOX_ID=", "HTTP_PROXY=http://sbx-", "@egress:3128", "WARDEN_BACKEND_URL=http://weather.acme.test:8100"} {
		if !strings.Contains(env, w) {
			t.Errorf("env missing %q:\n%s", w, env)
		}
	}
	for _, r := range s.rows {
		if len(r.SecretHash) != 32 {
			t.Errorf("secret hash len %d", len(r.SecretHash))
		}
		if strings.Contains(env, string(r.SecretHash)) {
			t.Error("hash leaked")
		}
	}
}

func TestExecNotImplemented(t *testing.T) {
	srv, _, _ := newServer(t, false)
	if code, body := call(t, srv, "firewall", "POST", "/v1/exec", `{}`); code != 501 || body["code"] != CodeNotImplemented {
		t.Fatalf("got %d %v", code, body)
	}
}

func TestReadyz(t *testing.T) {
	srv, d, _ := newServer(t, false)
	resp, _ := http.Get(srv.URL + "/readyz")
	if resp.StatusCode != 200 {
		t.Fatalf("code %d", resp.StatusCode)
	}
	_ = resp.Body.Close()
	d.runtimes = []string{"runc"}
	resp, _ = http.Get(srv.URL + "/readyz")
	if resp.StatusCode != 503 {
		t.Fatalf("code %d", resp.StatusCode)
	}
	_ = resp.Body.Close()
}
