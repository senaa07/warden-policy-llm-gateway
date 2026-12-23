package sandboxclient_test

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/senaa07/warden/firewall/internal/mcpclient"
	"github.com/senaa07/warden/firewall/internal/sandboxclient"
)

// fakeManager records manager calls and answers POST /v1/sandboxes with an MCP endpoint.
type fakeManager struct {
	srv      *httptest.Server
	mcp      *httptest.Server
	mu       sync.Mutex
	posts    []string // run ids
	deletes  []string
	postWait chan struct{} // if set, POST blocks until closed
	postSeen chan struct{} // closed on the first POST arrival
	once     sync.Once
	auth     string
}

func newFakeManager(t *testing.T) *fakeManager {
	t.Helper()
	f := &fakeManager{postSeen: make(chan struct{})}
	tools := mcp.NewServer(&mcp.Implementation{Name: "t", Version: "1"}, nil)
	f.mcp = httptest.NewServer(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return tools }, nil))
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/sandboxes", func(w http.ResponseWriter, r *http.Request) {
		var b struct{ RunID, Server string }
		var raw map[string]string
		_ = json.NewDecoder(r.Body).Decode(&raw)
		b.RunID = raw["run_id"]
		f.mu.Lock()
		f.posts = append(f.posts, b.RunID)
		f.auth = r.Header.Get("Authorization")
		f.mu.Unlock()
		f.once.Do(func() { close(f.postSeen) })
		if f.postWait != nil {
			<-f.postWait
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"sandbox_id": "s-" + b.RunID, "endpoint": f.mcp.URL, "runtime": "runsc"})
	})
	mux.HandleFunc("DELETE /v1/runs/{run_id}", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.deletes = append(f.deletes, r.PathValue("run_id"))
		f.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"runtime": "runsc", "runsc_available": true})
	})
	f.srv = httptest.NewServer(mux)
	t.Cleanup(func() { f.mcp.CloseClientConnections(); f.srv.Close(); f.mcp.Close() })
	return f
}

func (f *fakeManager) client() *sandboxclient.Client {
	return &sandboxclient.Client{BaseURL: f.srv.URL, Mint: func() (string, error) { return "tok", nil }}
}

func (f *fakeManager) snapshot() (posts, deletes []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.posts...), append([]string(nil), f.deletes...)
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for range 200 {
		if ok() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out: %s", what)
}

// The transport acquires a sandbox per run and waits until it listens.
func TestTransport(t *testing.T) {
	t.Run("acquires per run", func(t *testing.T) {
		f := newFakeManager(t)
		c := f.client()
		m := mcpclient.NewManager(c.Transport())
		ctx := context.Background()
		for _, run := range []string{"run-a", "run-b"} {
			s, err := m.Get(ctx, run, "mail")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := s.ListTools(ctx); err != nil {
				t.Fatal(err)
			}
		}
		posts, _ := f.snapshot()
		if len(posts) != 2 || posts[0] != "run-a" || posts[1] != "run-b" {
			t.Fatalf("posts=%v", posts)
		}
		if f.auth != "Bearer tok" {
			t.Fatalf("auth=%q", f.auth)
		}
		ep, err := c.Acquire(ctx, "run-c", "mail")
		if err != nil || ep != f.mcp.URL {
			t.Fatalf("endpoint=%q err=%v", ep, err)
		}
	})

	// The manager answers once the container runs; the tool server inside may listen a moment later.
	t.Run("waits for the sandbox to listen", func(t *testing.T) {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := l.Addr().String()
		_ = l.Close() // port is closed now; reopen it after the POST has answered
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]string{"endpoint": "http://" + addr + "/mcp"})
		}))
		defer srv.Close()
		c := &sandboxclient.Client{BaseURL: srv.URL, Mint: func() (string, error) { return "t", nil }}
		go func() {
			time.Sleep(600 * time.Millisecond)
			if l2, err := net.Listen("tcp", addr); err == nil {
				time.Sleep(3 * time.Second)
				_ = l2.Close()
			}
		}()
		if _, err := c.Transport()(context.Background(), "r", "mail"); err != nil {
			t.Fatal(err)
		}
	})
}

// A manager that is down, errors, or fails an exec is SANDBOX_UNAVAILABLE.
func TestManagerFailuresAreUnavailable(t *testing.T) {
	t.Run("manager down", func(t *testing.T) {
		f := newFakeManager(t)
		c := f.client()
		f.srv.Close()
		if _, err := c.Acquire(context.Background(), "r", "mail"); !errors.Is(err, sandboxclient.ErrUnavailable) {
			t.Fatalf("acquire: %v", err)
		}
		if err := c.ReleaseRun(context.Background(), "r"); !errors.Is(err, sandboxclient.ErrUnavailable) {
			t.Fatalf("release: %v", err)
		}
		if _, _, err := c.Ready(context.Background()); !errors.Is(err, sandboxclient.ErrUnavailable) {
			t.Fatalf("ready: %v", err)
		}
		m := mcpclient.NewManager(c.Transport())
		if _, err := m.Get(context.Background(), "r", "mail"); !errors.Is(err, sandboxclient.ErrUnavailable) {
			t.Fatalf("get: %v", err)
		}
	})

	t.Run("manager error", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusConflict)
			_, _ = w.Write([]byte(`{"code":"IMAGE_NOT_PINNED"}`))
		}))
		defer srv.Close()
		c := &sandboxclient.Client{BaseURL: srv.URL, Mint: func() (string, error) { return "t", nil }}
		_, err := c.Acquire(context.Background(), "r", "mail")
		if !errors.Is(err, sandboxclient.ErrUnavailable) {
			t.Fatal(err)
		}
	})

	t.Run("exec errors", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusConflict)
			_, _ = w.Write([]byte(`{"code":"IMAGE_NOT_PINNED"}`))
		}))
		defer srv.Close()
		c := &sandboxclient.Client{BaseURL: srv.URL, Mint: func() (string, error) { return "tok", nil }}
		if _, err := c.Exec(t.Context(), "r", "c", "1", nil); !errors.Is(err, sandboxclient.ErrUnavailable) || errors.Is(err, sandboxclient.ErrReplyLost) {
			t.Fatalf("want ErrUnavailable, got %v", err)
		}
		dead := &sandboxclient.Client{BaseURL: "http://127.0.0.1:1", Mint: func() (string, error) { return "tok", nil }}
		if _, err := dead.Exec(t.Context(), "r", "c", "1", nil); !errors.Is(err, sandboxclient.ErrUnavailable) || errors.Is(err, sandboxclient.ErrReplyLost) {
			t.Fatalf("manager down: want ErrUnavailable, got %v", err)
		}
		// The request arrived and no usable answer came back: the code may have run.
		for name, h := range map[string]http.HandlerFunc{
			"cut off":   func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) },
			"malformed": func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("{")) },
			"after a start": func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(504)
				_, _ = w.Write([]byte(`{"code":"TOOL_REPLY_LOST"}`))
			},
		} {
			lost := httptest.NewServer(h)
			c := &sandboxclient.Client{BaseURL: lost.URL, Mint: func() (string, error) { return "tok", nil }}
			if _, err := c.Exec(t.Context(), "r", "c", "1", nil); !errors.Is(err, sandboxclient.ErrReplyLost) {
				t.Errorf("%s: want ErrReplyLost, got %v", name, err)
			}
			lost.Close()
		}
	})
}

// A halt releases a run's sandboxes, also when it lands during an acquire.
func TestHaltReleasesSandboxes(t *testing.T) {
	t.Run("halt releases", func(t *testing.T) {
		f := newFakeManager(t)
		m := mcpclient.NewManager(f.client().Transport())
		m.SetReleaser(f.client().ReleaseRun)
		if _, err := m.Get(context.Background(), "run-h", "mail"); err != nil {
			t.Fatal(err)
		}
		m.CloseRun("run-h")
		eventually(t, "DELETE /v1/runs/run-h", func() bool { _, d := f.snapshot(); return len(d) == 1 && d[0] == "run-h" })
	})

	// Review focus 4: a run closed while its sandbox start is in flight must not leak the sandbox.
	t.Run("halt during acquire releases", func(t *testing.T) {
		f := newFakeManager(t)
		f.postWait = make(chan struct{})
		m := mcpclient.NewManager(f.client().Transport())
		m.SetReleaser(f.client().ReleaseRun)
		done := make(chan error, 1)
		go func() { _, err := m.Get(context.Background(), "run-x", "mail"); done <- err }()
		<-f.postSeen
		m.CloseRun("run-x")
		close(f.postWait)
		if err := <-done; err == nil {
			t.Fatal("Get returned a session for a run closed while connecting")
		}
		// CloseRun's own DELETE raced the POST; the late one after the POST returned must follow.
		eventually(t, "two DELETEs", func() bool { _, d := f.snapshot(); return len(d) >= 2 })
		if _, err := m.Get(context.Background(), "run-x", "mail"); !errors.Is(err, mcpclient.ErrRunClosed) {
			t.Fatalf("session cached or reconnected: %v", err)
		}
	})
}

// Ready and Exec reach the manager.
func TestReadyAndExec(t *testing.T) {
	t.Run("ready", func(t *testing.T) {
		f := newFakeManager(t)
		rt, ok, err := f.client().Ready(context.Background())
		if err != nil || rt != "runsc" || !ok {
			t.Fatal(rt, ok, err)
		}
	})

	t.Run("exec", func(t *testing.T) {
		var got map[string]any
		var auth string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			auth = r.Header.Get("Authorization")
			_ = json.NewDecoder(r.Body).Decode(&got)
			_ = json.NewEncoder(w).Encode(sandboxclient.ExecResult{ExitCode: 0, StdoutB64: "b2s=", Files: []sandboxclient.ExecFile{{Name: "a.txt", B64: "QQ=="}}, KilledReason: "oom"})
		}))
		defer srv.Close()
		c := &sandboxclient.Client{BaseURL: srv.URL, Mint: func() (string, error) { return "tok", nil }}
		res, err := c.Exec(t.Context(), "run1", "tc1", "print(1)", []sandboxclient.ExecInput{{Name: "v_a", B64: "aGk="}})
		if err != nil {
			t.Fatal(err)
		}
		if auth != "Bearer tok" || got["run_id"] != "run1" || got["call_id"] != "tc1" || got["code"] != "print(1)" {
			t.Errorf("request: auth=%q body=%v", auth, got)
		}
		if res.StdoutB64 != "b2s=" || len(res.Files) != 1 || res.KilledReason != "oom" {
			t.Errorf("res = %+v", res)
		}
	})
}
