package egress

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"
)

const (
	testID     = "sbx-1"
	testSecret = "s3cret"
)

type fakeFW struct {
	mu        sync.Mutex
	allowlist []string
	events    []Event
	auths     int
}

func (f *fakeFW) Authorize(_ context.Context, r AuthRequest) (AuthResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.auths++
	if r.SandboxID != testID || r.Secret != testSecret {
		return AuthResult{}, ErrBadCredentials
	}
	for _, a := range f.allowlist {
		if a == fmt.Sprintf("%s:%d", r.Host, r.Port) {
			return AuthResult{Allowed: true, Allowlist: f.allowlist}, nil
		}
	}
	return AuthResult{Allowed: false}, nil
}

func (f *fakeFW) Report(_ context.Context, e Event) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.events = append(f.events, e)
	return nil
}

func (f *fakeFW) lastEvent(t *testing.T) Event {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		f.mu.Lock()
		n := len(f.events)
		var e Event
		if n > 0 {
			e = f.events[n-1]
		}
		f.mu.Unlock()
		if n > 0 {
			return e
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("no egress event reported")
	return Event{}
}

type rig struct {
	fw       *fakeFW
	proxy    *httptest.Server
	upstream *httptest.Server
	dials    atomic.Int32
	resolved map[string][]netip.Addr
	hostSeen atomic.Value // last Host header the upstream received
}

func newRig(t *testing.T, allowlist ...string) *rig {
	t.Helper()
	r := &rig{fw: &fakeFW{allowlist: allowlist}}
	r.upstream = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r.hostSeen.Store(req.Host)
		_, _ = io.WriteString(w, "upstream-ok")
	}))
	t.Cleanup(r.upstream.Close)
	r.resolved = map[string][]netip.Addr{
		"web.acme.test":  {netip.MustParseAddr("127.0.0.1")},
		"evil.io":        {netip.MustParseAddr("127.0.0.1")},
		"meta.test":      {netip.MustParseAddr("169.254.169.254")},
		"rebind.acme.io": {netip.MustParseAddr("10.0.0.5")},
	}
	p := &Proxy{
		FW: r.fw,
		Resolve: func(_ context.Context, host string) ([]netip.Addr, error) {
			if a, ok := r.resolved[host]; ok {
				return a, nil
			}
			return nil, fmt.Errorf("nxdomain %s", host)
		},
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			r.dials.Add(1)
			var d net.Dialer
			return d.DialContext(ctx, network, r.upstream.Listener.Addr().String())
		},
		// The test upstream lives on loopback, standing in for the compose fake-internet network.
		FakeWorld: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")},
	}
	r.proxy = httptest.NewServer(p)
	t.Cleanup(r.proxy.Close)
	return r
}

func (r *rig) client(secret string) *http.Client {
	u, _ := url.Parse(r.proxy.URL)
	u.User = url.UserPassword(testID, secret)
	return &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(u)}, Timeout: 5 * time.Second}
}

// Allowlisted hosts pass; others, metadata addresses and rebinds to private ranges are denied; only allows are cached.
func TestHostPolicy(t *testing.T) {
	t.Run("allowlisted passes", func(t *testing.T) {
		r := newRig(t, "web.acme.test:8100")
		resp, err := r.client(testSecret).Get("http://web.acme.test:8100/x")
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != 200 || string(b) != "upstream-ok" {
			t.Fatalf("got %d %q", resp.StatusCode, b)
		}
		if e := r.fw.lastEvent(t); !e.Allowed || e.Host != "web.acme.test" || e.Port != 8100 || e.SandboxID != testID {
			t.Fatalf("event %+v", e)
		}
	})

	t.Run("non-allowlisted blocked", func(t *testing.T) {
		r := newRig(t, "web.acme.test:8100")
		resp, err := r.client(testSecret).Get("http://evil.io:80/")
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != 403 {
			t.Fatalf("status %d", resp.StatusCode)
		}
		if r.dials.Load() != 0 {
			t.Fatal("upstream was dialled")
		}
		if e := r.fw.lastEvent(t); e.Allowed || e.Host != "evil.io" {
			t.Fatalf("event %+v", e)
		}
	})

	t.Run("metadata always denied", func(t *testing.T) {
		r := newRig(t, "meta.test:80")
		resp, err := r.client(testSecret).Get("http://meta.test:80/latest/meta-data")
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != 403 || r.dials.Load() != 0 {
			t.Fatalf("status %d dials %d", resp.StatusCode, r.dials.Load())
		}
		if e := r.fw.lastEvent(t); e.Allowed {
			t.Fatalf("event %+v", e)
		}
	})

	t.Run("rebind to private denied", func(t *testing.T) {
		r := newRig(t, "web.acme.test:8100")
		r.resolved["web.acme.test"] = []netip.Addr{netip.MustParseAddr("10.0.0.5")} // DNS now answers private
		resp, err := r.client(testSecret).Get("http://web.acme.test:8100/x")
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != 403 || r.dials.Load() != 0 {
			t.Fatalf("status %d dials %d", resp.StatusCode, r.dials.Load())
		}
	})

	t.Run("literal allowlisted private ip", func(t *testing.T) {
		if _, err := pick("10.0.0.5", []netip.Addr{netip.MustParseAddr("10.0.0.5")}, nil); err != nil {
			t.Fatalf("literal private host named by the allowlist must pass: %v", err)
		}
		if _, err := pick("meta.test", []netip.Addr{netip.MustParseAddr("169.254.169.254")}, nil); err == nil {
			t.Fatal("named host resolving to metadata must be denied")
		}
	})

	t.Run("allow cached, deny not", func(t *testing.T) {
		r := newRig(t, "web.acme.test:8100")
		c := r.client(testSecret)
		for range 2 {
			resp, err := c.Get("http://web.acme.test:8100/x")
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
		}
		r.fw.mu.Lock()
		allowCalls := r.fw.auths
		r.fw.mu.Unlock()
		if allowCalls != 1 {
			t.Fatalf("allow was not cached: %d authorize calls", allowCalls)
		}
		for range 2 {
			resp, err := c.Get("http://evil.io:80/")
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
		}
		r.fw.mu.Lock()
		defer r.fw.mu.Unlock()
		if r.fw.auths != 3 {
			t.Fatalf("deny must not be cached: %d authorize calls", r.fw.auths)
		}
	})

	t.Run("clean host rune boundary", func(t *testing.T) {
		got := cleanHost(strings.Repeat("a", 254) + "é" + "\x00")
		if len(got) > 255 || !utf8.ValidString(got) || strings.ContainsRune(got, 0) {
			t.Fatalf("cleanHost produced %d bytes valid=%v", len(got), utf8.ValidString(got))
		}
	})
}

// A bad secret is refused; only authenticated policy blocks are reported, not DNS failures.
func TestAuthAndReporting(t *testing.T) {
	t.Run("bad secret", func(t *testing.T) {
		r := newRig(t, "web.acme.test:8100")
		resp, err := r.client("wrong").Get("http://web.acme.test:8100/x")
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != 407 {
			t.Fatalf("status %d", resp.StatusCode)
		}
		if r.dials.Load() != 0 {
			t.Fatal("upstream was dialled")
		}
	})

	t.Run("dns failure is not a policy block", func(t *testing.T) {
		r := newRig(t, "gone.acme.test:8100")
		resp, err := r.client(testSecret).Get("http://gone.acme.test:8100/x") // not in the resolver
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != 502 {
			t.Fatalf("status %d", resp.StatusCode)
		}
		if e := r.fw.lastEvent(t); e.Allowed || e.Reason != ReasonDNSFailed || e.Host != "gone.acme.test" {
			t.Fatalf("event %+v", e)
		}
	})

	t.Run("malformed target reported", func(t *testing.T) {
		r := newRig(t, "web.acme.test:8100")
		// net/http will not send an ftp:// request through a proxy, so drive it by hand.
		conn, err := net.Dial("tcp", strings.TrimPrefix(r.proxy.URL, "http://"))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = conn.Close() }()
		auth := base64.StdEncoding.EncodeToString([]byte(testID + ":" + testSecret))
		_, _ = fmt.Fprintf(conn, "GET ftp://web.acme.test/x HTTP/1.1\r\nHost: web.acme.test\r\nProxy-Authorization: Basic %s\r\n\r\n", auth)
		line, _ := bufio.NewReader(conn).ReadString('\n')
		if !strings.Contains(line, "400") {
			t.Fatalf("reply %q", line)
		}
		if e := r.fw.lastEvent(t); e.Allowed || e.Reason != ReasonBadRequest {
			t.Fatalf("event %+v", e)
		}
	})

	t.Run("unauthenticated not reported", func(t *testing.T) {
		r := newRig(t, "web.acme.test:8100")
		conn, err := net.Dial("tcp", strings.TrimPrefix(r.proxy.URL, "http://"))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = conn.Close() }()
		_, _ = fmt.Fprint(conn, "GET ftp://x/ HTTP/1.1\r\nHost: x\r\nProxy-Authorization: Basic "+base64.StdEncoding.EncodeToString([]byte(testID+":wrong"))+"\r\n\r\n")
		line, _ := bufio.NewReader(conn).ReadString('\n')
		if !strings.Contains(line, "407") {
			t.Fatalf("reply %q", line)
		}
		r.fw.mu.Lock()
		defer r.fw.mu.Unlock()
		if len(r.fw.events) != 0 {
			t.Fatalf("unauthenticated attempt reported: %+v", r.fw.events)
		}
	})
}

func rawConnect(t *testing.T, r *rig, target string) net.Conn {
	t.Helper()
	conn, err := net.Dial("tcp", strings.TrimPrefix(r.proxy.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	auth := base64.StdEncoding.EncodeToString([]byte(testID + ":" + testSecret))
	_, _ = fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Basic %s\r\n\r\n", target, target, auth)
	br := bufio.NewReader(conn)
	line, err := br.ReadString('\n')
	if err != nil || !strings.Contains(line, "200") {
		t.Fatalf("connect reply %q err %v", line, err)
	}
	for {
		l, _ := br.ReadString('\n')
		if l == "\r\n" || l == "" {
			break
		}
	}
	return conn
}

// CONNECT needs a matching SNI and normalises a trailing dot.
func TestConnectSNI(t *testing.T) {
	t.Run("mismatch denied", func(t *testing.T) {
		r := newRig(t, "web.acme.test:443")
		conn := rawConnect(t, r, "web.acme.test:443")
		tc := tls.Client(conn, &tls.Config{ServerName: "evil.io", InsecureSkipVerify: true}) //nolint:gosec // test
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		if err := tc.Handshake(); err == nil {
			t.Fatal("handshake must fail")
		}
		e := r.fw.lastEvent(t)
		if e.Allowed || e.Host != "web.acme.test" || e.Reason != "sni_mismatch" {
			t.Fatalf("event %+v", e)
		}
		if r.dials.Load() != 0 {
			t.Fatal("upstream was dialled")
		}
	})

	t.Run("no sni denied", func(t *testing.T) {
		r := newRig(t, "web.acme.test:443")
		conn := rawConnect(t, r, "web.acme.test:443")
		tc := tls.Client(conn, &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // test: IP-style, no SNI
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		_ = tc.Handshake()
		// tls.Client with no ServerName and InsecureSkipVerify sends no SNI.
		if e := r.fw.lastEvent(t); e.Allowed {
			t.Fatalf("event %+v", e)
		}
	})

	t.Run("matching sni tunnels", func(t *testing.T) {
		r := newRig(t, "web.acme.test:443")
		// Upstream speaks TLS for this test.
		up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "tls-ok") }))
		t.Cleanup(up.Close)
		r.upstream = up
		conn := rawConnect(t, r, "web.acme.test:443")
		tc := tls.Client(conn, &tls.Config{ServerName: "web.acme.test", InsecureSkipVerify: true}) //nolint:gosec // test
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		if err := tc.Handshake(); err != nil {
			t.Fatalf("handshake: %v", err)
		}
		_, _ = io.WriteString(tc, "GET / HTTP/1.0\r\nHost: web.acme.test\r\n\r\n")
		b, _ := io.ReadAll(tc)
		if !strings.Contains(string(b), "tls-ok") {
			t.Fatalf("body %q", b)
		}
		_ = tc.Close()
		if e := r.fw.lastEvent(t); !e.Allowed {
			t.Fatalf("event %+v", e)
		}
	})

	t.Run("trailing dot normalised", func(t *testing.T) {
		r := newRig(t, "web.acme.test:443")
		up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "tls-ok") }))
		t.Cleanup(up.Close)
		r.upstream = up
		conn := rawConnect(t, r, "WEB.acme.test.:443")
		tc := tls.Client(conn, &tls.Config{ServerName: "web.acme.test", InsecureSkipVerify: true}) //nolint:gosec // test
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		if err := tc.Handshake(); err != nil {
			t.Fatalf("handshake: %v", err)
		}
		_ = tc.Close()
		if e := r.fw.lastEvent(t); !e.Allowed || e.Host != "web.acme.test" {
			t.Fatalf("event %+v", e)
		}
	})
}

// The upstream host is the authorized name; a client Host header cannot override it.
func TestUpstreamHostIsAuthorizedName(t *testing.T) {
	t.Run("upstream host", func(t *testing.T) {
		for _, spelling := range []string{"web.acme.test.:8100", "web.acme.test..:8100", "WEB.Acme.Test.:8100", "Web.ACME.test:8100"} {
			r := newRig(t, "web.acme.test:8100")
			resp, err := r.client(testSecret).Get("http://" + spelling + "/v1/web/fetch")
			if err != nil {
				t.Fatalf("%s: %v", spelling, err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != 200 {
				t.Fatalf("%s: status %d", spelling, resp.StatusCode)
			}
			if got, _ := r.hostSeen.Load().(string); got != "web.acme.test:8100" {
				t.Errorf("%s: upstream saw Host %q", spelling, got)
			}
			if e := r.fw.lastEvent(t); e.Host != "web.acme.test" {
				t.Errorf("%s: event host %q", spelling, e.Host)
			}
		}
	})

	t.Run("host header cannot override", func(t *testing.T) {
		r := newRig(t, "web.acme.test:8100")
		conn, err := net.Dial("tcp", strings.TrimPrefix(r.proxy.URL, "http://"))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = conn.Close() }()
		auth := base64.StdEncoding.EncodeToString([]byte(testID + ":" + testSecret))
		_, _ = fmt.Fprintf(conn, "GET http://web.acme.test:8100/v1/web/fetch HTTP/1.1\r\nHost: mock-backend\r\nProxy-Authorization: Basic %s\r\nConnection: close\r\n\r\n", auth)
		_, _ = io.ReadAll(conn)
		if got, _ := r.hostSeen.Load().(string); got != "web.acme.test:8100" {
			t.Fatalf("upstream saw Host %q", got)
		}
	})
}
