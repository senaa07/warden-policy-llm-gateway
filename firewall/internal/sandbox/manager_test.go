package sandbox

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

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

// Sandboxes run read-only with the egress env and pinned extra hosts only where the profile has an egress allowlist.
func TestHostConfig(t *testing.T) {
	t.Run("readonly profile", func(t *testing.T) {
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
		// Strict decode into the SDK struct: every hardening field must survive.
		sdk, err := DecodeHostConfig(hc)
		if err != nil {
			t.Fatal(err)
		}
		if sdk.Runtime != "runsc" || sdk.PidsLimit == nil || *sdk.PidsLimit != 64 || !sdk.ReadonlyRootfs || sdk.Privileged ||
			!reflect.DeepEqual([]string(sdk.CapDrop), []string{"ALL"}) || !reflect.DeepEqual(sdk.SecurityOpt, []string{"no-new-privileges"}) ||
			sdk.NanoCPUs != 500000000 || sdk.Memory != 268435456 || sdk.MemorySwap != 268435456 ||
			!reflect.DeepEqual(sdk.Tmpfs, map[string]string{"/tmp": "size=64m,noexec,nosuid"}) || len(sdk.Binds) != 0 || len(sdk.Mounts) != 0 {
			t.Errorf("round trip lost hardening: %+v", sdk)
		}
		bad := HostConfig(Profile{ID: "tool-readonly", Runtime: "runsc"})
		bad["CapDrops"] = bad["CapDrop"] // encoding/json matches case-insensitively, so misspell it for real
		delete(bad, "CapDrop")
		if _, err := DecodeHostConfig(bad); err == nil {
			t.Error("misspelled hardening key was accepted")
		}
	})

	t.Run("egress env and peers", func(t *testing.T) {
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
	})

	// Sandboxes have no working DNS under runsc (Docker's embedded resolver is unreachable), so the
	// manager pins the one peer each profile needs in /etc/hosts, with its address on the run network.
	t.Run("extra hosts pin the peer", func(t *testing.T) {
		for profile, peer := range map[string]string{"tool-egress": "egress", "tool-readonly": "mock-backend"} {
			srv, d, s := newServer(t, false)
			info := s.servers["weather"]
			info.Profile.ID = profile
			s.servers["weather"] = info
			create(t, srv, "r1", "weather")
			var c *fakeCtr
			for _, id := range d.sandboxes() {
				c = d.containers[id]
			}
			var peerIP string
			for _, ctr := range d.containers {
				if ctr.Name == peer {
					peerIP, _ = d.ContainerIP(context.Background(), NetworkName("r1", "weather"), ctr.ID)
				}
			}
			if peerIP == "" {
				t.Fatalf("%s: peer %s has no address on the run network", profile, peer)
			}
			if want := []string{peer + ":" + peerIP}; !slices.Equal(c.Spec.ExtraHosts, want) {
				t.Errorf("%s: ExtraHosts %v, want %v", profile, c.Spec.ExtraHosts, want)
			}
		}
	})
}

// Only runsc is allowed, runc only under the dev flag, and readiness reports which runtime sandboxes use.
func TestRuntimeSelection(t *testing.T) {
	t.Run("dev runc refused without the flag", func(t *testing.T) {
		m := &Manager{Docker: newFakeDocker(), Store: newFakeStore()}
		if _, e := m.Runtime(t.Context(), Profile{ID: "p", Runtime: "runc"}); e == nil || e.Code != CodeRuntimeRefused {
			t.Fatalf("want RUNTIME_REFUSED, got %v", e)
		}
		m.AllowRunc = true
		if rt, e := m.Runtime(t.Context(), Profile{ID: "p", Runtime: "runc"}); e != nil || rt != "runc" {
			t.Fatalf("dev flag: rt=%q err=%v", rt, e)
		}
	})

	t.Run("missing runsc refused", func(t *testing.T) {
		srv, d, _ := newServer(t, false)
		d.runtimes = []string{"runc"}
		code, body := create(t, srv, "r1", "weather")
		if code != 503 || body["code"] != CodeRuntimeRefused {
			t.Fatalf("got %d %v", code, body)
		}
		if d.creates != 0 {
			t.Fatal("container created without runsc")
		}
	})

	t.Run("only runsc or dev runc", func(t *testing.T) {
		d := newFakeDocker()
		d.runtimes = []string{"runc", "runsc", "crun"}
		m := &Manager{Docker: d, Store: newFakeStore(), AllowRunc: true}
		if _, e := m.Runtime(t.Context(), Profile{ID: "p", Runtime: "crun"}); e == nil || e.Code != CodeRuntimeRefused {
			t.Fatalf("crun with dev flag: %v", e)
		}
		if rt, e := m.Runtime(t.Context(), Profile{ID: "p", Runtime: "runc"}); e != nil || rt != "runc" {
			t.Fatalf("runc with dev flag: %q %v", rt, e)
		}
	})

	t.Run("readyz", func(t *testing.T) {
		srv, d, _ := newServer(t, false)
		resp, _ := http.Get(srv.URL + "/readyz")
		if resp.StatusCode != 401 {
			t.Fatalf("unauthenticated readyz: code %d, want 401", resp.StatusCode)
		}
		_ = resp.Body.Close()
		if code, body := call(t, srv, "api", "GET", "/readyz", ""); code != 401 {
			t.Fatalf("wrong caller: %d %v", code, body)
		}
		if code, body := call(t, srv, "firewall", "GET", "/readyz", ""); code != 200 || body["runtime"] != "runsc" {
			t.Fatalf("got %d %v", code, body)
		}
		d.runtimes = []string{"runc"}
		if code, _ := call(t, srv, "firewall", "GET", "/readyz", ""); code != 503 {
			t.Fatalf("code %d", code)
		}
	})

	t.Run("ready reports the runtime under dev runc", func(t *testing.T) {
		d, s := newFakeDocker(), newFakeStore() // daemon has runc and runsc, every profile asks for runsc
		m := &Manager{Docker: d, Store: s, AllowRunc: true}
		if rt, avail, e := m.Ready(t.Context()); e != nil || rt != "runsc" || !avail {
			t.Fatalf("all runsc profiles: %q %v %v", rt, avail, e)
		}
		// One profile asks for runc (dev only): sandboxes of that profile run under runc, so say so.
		info := s.servers["docs"]
		info.Profile.Runtime = "runc"
		s.servers["docs"] = info
		if rt, avail, e := m.Ready(t.Context()); e != nil || rt != "runc" || !avail {
			t.Fatalf("a runc profile: %q %v %v", rt, avail, e)
		}
		// Without the dev flag a runc profile is refused, so the manager is not ready.
		m.AllowRunc = false
		if _, _, e := m.Ready(t.Context()); e == nil || e.Code != CodeRuntimeRefused {
			t.Fatalf("runc profile without dev flag: %v", e)
		}
		// No runsc on the daemon: dev mode falls back to runc, and says so.
		d.runtimes = []string{"runc"}
		m.AllowRunc = true
		s.servers["docs"] = ServerInfo{ImageDigest: info.ImageDigest, Profile: Profile{ID: "tool-readonly", Runtime: "runsc"}}
		if rt, avail, e := m.Ready(t.Context()); e != nil || rt != "runc" || avail {
			t.Fatalf("no runsc, dev mode: %q %v %v", rt, avail, e)
		}
	})
}

// The manager refuses non-firewall callers, unpinned or short image ids, unknown servers and extra flags.
func TestRequestRefusals(t *testing.T) {
	t.Run("caller must be the firewall", func(t *testing.T) {
		srv, _, _ := newServer(t, false)
		code, body := call(t, srv, "api", "POST", "/v1/sandboxes", `{"run_id":"r","server":"weather"}`)
		if code != 401 || body["code"] != "UNAUTHENTICATED" {
			t.Fatalf("got %d %v", code, body)
		}
	})

	t.Run("unpinned image", func(t *testing.T) {
		srv, d, _ := newServer(t, false)
		d.images = map[string]bool{}
		code, body := create(t, srv, "r1", "weather")
		if code != 409 || body["code"] != CodeImageNotPinned {
			t.Fatalf("got %d %v", code, body)
		}
		if d.creates != 0 || d.pulls != 0 {
			t.Fatalf("creates=%d pulls=%d, want 0", d.creates, d.pulls)
		}
	})

	t.Run("pin needs the full image id", func(t *testing.T) {
		for _, digest := range []string{"sha256:abc", "weather:latest", "sha256:" + strings.Repeat("A", 64), testImage + "0", ""} {
			srv, d, s := newServer(t, false)
			info := s.servers["weather"]
			info.ImageDigest = digest
			s.servers["weather"] = info
			d.images[digest] = true // even a present ref must be refused
			code, body := create(t, srv, "r1", "weather")
			if code != 409 || body["code"] != CodeImageNotPinned || d.creates != 0 {
				t.Errorf("digest %q: got %d %v creates=%d", digest, code, body, d.creates)
			}
		}
	})

	t.Run("unknown server", func(t *testing.T) {
		srv, _, _ := newServer(t, false)
		if code, body := create(t, srv, "r1", "nope"); code != 404 || body["code"] != CodeUnknownServer {
			t.Fatalf("got %d %v", code, body)
		}
	})

	t.Run("extra flags rejected", func(t *testing.T) {
		srv, d, _ := newServer(t, false)
		code, _ := call(t, srv, "firewall", "POST", "/v1/sandboxes", `{"run_id":"r","server":"weather","privileged":true}`)
		if code != 400 || d.creates != 0 {
			t.Fatalf("code=%d creates=%d", code, d.creates)
		}
	})
}

// Each run gets its own network and endpoint; creating the same run and server again reuses the sandbox.
func TestPerRunIsolation(t *testing.T) {
	t.Run("distinct networks", func(t *testing.T) {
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
	})

	t.Run("distinct endpoints", func(t *testing.T) {
		srv, d, _ := newServer(t, false)
		_, a := create(t, srv, "run-a", "weather")
		_, b := create(t, srv, "run-b", "weather")
		if a["endpoint"] == b["endpoint"] {
			t.Fatalf("both runs got %v", a["endpoint"])
		}
		seen := map[string]bool{}
		for _, id := range d.sandboxes() {
			for _, aliases := range d.containers[id].Nets {
				for _, al := range aliases {
					if seen[al] {
						t.Errorf("alias %q used twice", al)
					}
					seen[al] = true
					if strings.HasPrefix(al, "tool-") {
						t.Errorf("shared alias %q", al)
					}
				}
			}
		}
	})

	t.Run("create is idempotent", func(t *testing.T) {
		srv, d, _ := newServer(t, false)
		_, a := create(t, srv, "r1", "weather")
		_, b := create(t, srv, "r1", "weather")
		if a["sandbox_id"] != b["sandbox_id"] || d.creates != 1 {
			t.Fatalf("a=%v b=%v creates=%d", a, b, d.creates)
		}
		if a["endpoint"] != "http://"+a["sandbox_id"].(string)+":8200/mcp" || a["runtime"] != "runsc" {
			t.Fatalf("body %v", a)
		}
	})
}

// Deleting a run removes everything it owns and a dead sandbox is replaced.
func TestLifecycle(t *testing.T) {
	t.Run("delete run removes all", func(t *testing.T) {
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
	})

	t.Run("dead sandbox replaced", func(t *testing.T) {
		srv, d, s := newServer(t, false)
		_, a := create(t, srv, "r1", "weather")
		for _, id := range d.sandboxes() {
			d.containers[id].Started = false // crashed
		}
		_, b := create(t, srv, "r1", "weather")
		if a["sandbox_id"] == b["sandbox_id"] {
			t.Fatal("dead sandbox handed back")
		}
		if len(d.sandboxes()) != 1 || d.creates != 2 {
			t.Fatalf("sandboxes=%v creates=%d", d.sandboxes(), d.creates)
		}
		old := s.rows[a["sandbox_id"].(string)]
		if !old.Closed || old.Reason != "policy" {
			t.Fatalf("old row: %+v", old)
		}
	})
}

func debugServer(t *testing.T, on bool) (*httptest.Server, *fakeDocker) {
	t.Helper()
	d, s := newFakeDocker(), newFakeStore()
	m := &Manager{Docker: d, Store: s}
	mux := http.NewServeMux()
	(&API{M: m, DebugExec: on}).Register(mux, auth.Verifier{Secret: secret, Audience: "sandboxmgr"}.Middleware)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, d
}

// The debug exec route is absent by default and, when enabled, runs as the tool user for the firewall only.
func TestDebugRoutes(t *testing.T) {
	t.Run("absent by default", func(t *testing.T) {
		srv, d := debugServer(t, false)
		code, _ := call(t, srv, "firewall", "POST", "/v1/debug/exec", `{"run_id":"r1","server":"weather","argv":["id"]}`)
		if code != http.StatusNotFound {
			t.Fatalf("status = %d, want 404 (route must not exist)", code)
		}
		if len(d.execs) != 0 {
			t.Fatalf("exec ran with the route off: %v", d.execs)
		}
	})

	t.Run("tool user, firewall only", func(t *testing.T) {
		srv, d := debugServer(t, true)
		if code, _ := call(t, srv, "api", "POST", "/v1/debug/exec", `{"run_id":"r1","server":"weather","argv":["id"]}`); code != http.StatusUnauthorized {
			t.Fatalf("caller api: status = %d, want 401", code)
		}
		code, out := call(t, srv, "firewall", "POST", "/v1/debug/exec", `{"run_id":"r1","server":"weather","argv":["id","-u"]}`)
		if code != http.StatusOK || out["exit_code"] != float64(3) || out["stdout"] != "out" {
			t.Fatalf("exec = %d %v", code, out)
		}
		if len(d.execs) != 1 || d.execs[0] != "warden:id -u" {
			t.Fatalf("execs = %v, want one as the non-root tool user", d.execs)
		}
		if code, _ := call(t, srv, "firewall", "POST", "/v1/debug/exec", `{"run_id":"r1","server":"weather","argv":[],"privileged":true}`); code != http.StatusBadRequest {
			t.Fatalf("extra field: status = %d, want 400", code)
		}
	})
}

// The reaper stops idle sandboxes after the limit, keeps used ones and rechecks under the lock.
func TestReaper(t *testing.T) {
	t.Run("idle limit default and override", func(t *testing.T) {
		m := &Manager{}
		if m.idle() != DefaultIdle {
			t.Fatalf("default idle = %v", m.idle())
		}
		m.IdleAfter = 30 * time.Second
		if m.idle() != 30*time.Second {
			t.Fatalf("override idle = %v", m.idle())
		}
	})

	t.Run("keeps used, reaps idle", func(t *testing.T) {
		d, s := newFakeDocker(), newFakeStore()
		m := &Manager{Docker: d, Store: s, IdleAfter: time.Minute}
		ctx := context.Background()
		for _, srv := range []string{"weather", "docs"} {
			if _, e := m.Create(ctx, "r1", srv); e != nil {
				t.Fatal(e)
			}
		}
		// 45 s pass; weather is in use (touch), docs is not; 45 s more: docs has been idle 90 s.
		s.advance(45 * time.Second)
		if e := m.TouchRun(ctx, "r1", "weather"); e != nil {
			t.Fatal(e)
		}
		s.advance(45 * time.Second)
		if err := m.Reap(ctx); err != nil {
			t.Fatal(err)
		}
		if open, _ := s.Open(ctx, "r1", "weather"); open == nil {
			t.Fatal("a sandbox used 45s ago was reaped")
		}
		if open, _ := s.Open(ctx, "r1", "docs"); open != nil {
			t.Fatal("an idle sandbox was not reaped")
		}
	})

	t.Run("rechecks under the lock", func(t *testing.T) {
		d, s := newFakeDocker(), newFakeStore()
		m := &Manager{Docker: d, Store: s, IdleAfter: time.Minute}
		ctx := context.Background()
		if _, e := m.Create(ctx, "r1", "weather"); e != nil {
			t.Fatal(e)
		}
		s.advance(2 * time.Minute) // idle: Reap lists it as a candidate
		// A call lands after the candidate list but before the destroy decision.
		s.afterIdle = func() {
			if e := m.TouchRun(ctx, "r1", "weather"); e != nil {
				t.Error(e)
			}
		}
		if err := m.Reap(ctx); err != nil {
			t.Fatal(err)
		}
		if open, _ := s.Open(ctx, "r1", "weather"); open == nil {
			t.Fatal("Reap destroyed a sandbox that was used after it listed the candidates")
		}
	})
}

func TestTouchRouteIsFirewallOnlyAndNeverStartsASandbox(t *testing.T) {
	srv, d, s := newServer(t, true)
	body := `{"run_id":"r1","server":"weather"}`
	if code, _ := call(t, srv, "api", "POST", "/v1/sandboxes/touch", body); code != http.StatusUnauthorized {
		t.Fatalf("other caller: status = %d, want 401", code)
	}
	if code, _ := call(t, srv, "firewall", "POST", "/v1/sandboxes/touch", body); code != http.StatusNoContent {
		t.Fatalf("touch without a sandbox: status = %d, want 204", code)
	}
	if len(d.sandboxes()) != 0 || len(s.rows) != 0 {
		t.Fatal("touch started a sandbox")
	}
	if code, _ := call(t, srv, "firewall", "POST", "/v1/sandboxes/touch", `{"run_id":"r1","server":"weather","x":1}`); code != http.StatusBadRequest {
		t.Fatalf("extra field: status = %d, want 400", code)
	}
}

// Runs come and go for the life of the process: their locks must not pile up.
func TestLocksAreBounded(t *testing.T) {
	m := &Manager{}
	seen := map[*sync.Mutex]bool{}
	for i := range 10 * lockStripes {
		key := "run-" + strconv.Itoa(i) + "\x00mail"
		first, again := m.lockFor(key), m.lockFor(key)
		if first != again {
			t.Fatalf("%q: two locks for one key", key)
		}
		seen[first] = true
	}
	if len(seen) > lockStripes {
		t.Fatalf("%d locks for %d keys", len(seen), 10*lockStripes)
	}
}
