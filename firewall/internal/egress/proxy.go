package egress

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	cacheTTL    = 30 * time.Second
	sniffWait   = 10 * time.Second
	dialTimeout = 10 * time.Second
)

// Proxy is an HTTP forward and CONNECT proxy.
type Proxy struct {
	FW      Firewall
	Resolve Resolver // nil: DefaultResolver
	// Dial opens the upstream connection to an already validated ip:port (nil: net.Dialer).
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
	// FakeWorld lists prefixes (the compose fake-internet network) that are not treated as
	// private. An address there is still only reachable for an allowlisted host.
	FakeWorld []netip.Prefix
	Log       *slog.Logger
	Now       func() time.Time

	mu    sync.Mutex
	cache map[string]cacheEntry
	tr    *http.Transport
	once  sync.Once
}

type cacheEntry struct {
	list    []string
	expires time.Time
}

type dialKey struct{}

func (p *Proxy) logger() *slog.Logger {
	if p.Log != nil {
		return p.Log
	}
	return slog.Default()
}

func (p *Proxy) now() time.Time {
	if p.Now != nil {
		return p.Now()
	}
	return time.Now()
}

func (p *Proxy) init() {
	p.once.Do(func() {
		p.cache = map[string]cacheEntry{}
		p.tr = &http.Transport{
			Proxy:             nil,
			DisableKeepAlives: true,
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				addr, _ := ctx.Value(dialKey{}).(string)
				if addr == "" {
					return nil, errors.New("egress: no validated address")
				}
				return p.dial(ctx, network, addr)
			},
			ResponseHeaderTimeout: 30 * time.Second,
		}
	})
}

func (p *Proxy) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	if p.Dial != nil {
		return p.Dial(ctx, network, addr)
	}
	d := net.Dialer{Timeout: dialTimeout}
	return d.DialContext(ctx, network, addr)
}

// verdict is the outcome of checking one destination.
type verdict struct {
	id, host string
	port     int
	addr     string // validated ip:port to dial
	status   int    // 0 means allowed
	reason   string
}

func parseProxyAuth(r *http.Request) (id, secret string, ok bool) {
	h := r.Header.Get("Proxy-Authorization")
	scheme, rest, found := strings.Cut(h, " ")
	if !found || !strings.EqualFold(scheme, "Basic") {
		return "", "", false
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(rest))
	if err != nil {
		return "", "", false
	}
	id, secret, found = strings.Cut(string(raw), ":")
	return id, secret, found && id != "" && secret != ""
}

func splitTarget(hostport, defPort string) (string, int, error) {
	host, ps, err := net.SplitHostPort(hostport)
	if err != nil {
		host, ps = strings.Trim(hostport, "[]"), defPort
	}
	port, err := strconv.Atoi(ps)
	if err != nil || port < 1 || port > 65535 || host == "" {
		return "", 0, fmt.Errorf("bad target %q", hostport)
	}
	return normHost(host), port, nil
}

func cacheKey(id, secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return id + ":" + hex.EncodeToString(sum[:])
}

// authorize asks the firewall (or the 30 s allowlist cache) whether host:port is allowed. Only an
// allow is cached; a deny always goes back to the firewall.
func (p *Proxy) authorize(ctx context.Context, id, secret, host string, port int) (bool, error) {
	key := cacheKey(id, secret)
	entry := host + ":" + strconv.Itoa(port)
	p.mu.Lock()
	e, ok := p.cache[key]
	p.mu.Unlock()
	if ok && p.now().Before(e.expires) && slices.Contains(e.list, entry) {
		return true, nil
	}
	res, err := p.FW.Authorize(ctx, AuthRequest{SandboxID: id, Secret: secret, Host: host, Port: port})
	if err != nil {
		return false, err
	}
	if !res.Allowed {
		return false, nil
	}
	list := make([]string, len(res.Allowlist))
	for i, a := range res.Allowlist {
		list[i] = strings.ToLower(a)
	}
	p.mu.Lock()
	p.cache[key] = cacheEntry{list: list, expires: p.now().Add(cacheTTL)}
	p.mu.Unlock()
	return true, nil
}

// check authorizes the destination and validates its resolved addresses.
func (p *Proxy) check(ctx context.Context, id, secret, host string, port int) verdict {
	v := verdict{id: id, host: host, port: port}
	allowed, err := p.authorize(ctx, id, secret, host, port)
	switch {
	case errors.Is(err, ErrBadCredentials):
		v.status, v.reason = http.StatusProxyAuthRequired, "bad_credentials"
		return v
	case err != nil:
		p.logger().Error("egress authorize failed", "sandbox", id, "err", err)
		v.status, v.reason = http.StatusBadGateway, "firewall_unavailable"
		return v
	case !allowed:
		v.status, v.reason = http.StatusForbidden, "not_allowlisted"
		return v
	}
	var addrs []netip.Addr
	if a, perr := netip.ParseAddr(host); perr == nil {
		addrs = []netip.Addr{a}
	} else {
		resolve := p.Resolve
		if resolve == nil {
			resolve = DefaultResolver
		}
		addrs, err = resolve(ctx, host)
		if err != nil || len(addrs) == 0 {
			v.status, v.reason = http.StatusBadGateway, ReasonDNSFailed
			return v
		}
	}
	ip, err := pick(host, addrs, p.FakeWorld)
	if err != nil {
		v.status, v.reason = http.StatusForbidden, "private_address"
		return v
	}
	v.addr = net.JoinHostPort(ip.String(), strconv.Itoa(port))
	return v
}

// Reasons the firewall treats as infrastructure or malformed input, never as exfiltration: it
// records them but does not halt the run. Every other denied reason is a policy block.
const (
	ReasonDNSFailed  = "dns_failed"
	ReasonBadRequest = "bad_request"
)

// deny answers a failed check. Authenticated denials are reported (a 403 policy block halts the
// run; dns_failed is recorded only). An unauthenticated 407 cannot be attributed and is not.
func (p *Proxy) deny(ctx context.Context, w http.ResponseWriter, v verdict) {
	if v.status == http.StatusForbidden || v.reason == ReasonDNSFailed {
		p.report(ctx, Event{SandboxID: v.id, Host: v.host, Port: v.port, Allowed: false, Reason: v.reason})
	}
	if v.status == http.StatusProxyAuthRequired {
		w.Header().Set("Proxy-Authenticate", `Basic realm="warden-egress"`)
	}
	http.Error(w, v.reason, v.status)
}

func (p *Proxy) report(ctx context.Context, e Event) {
	if err := p.FW.Report(context.WithoutCancel(ctx), e); err != nil {
		p.logger().Error("egress event report failed", "sandbox", e.SandboxID, "host", e.Host, "allowed", e.Allowed, "err", err)
	}
}

// ServeHTTP implements http.Handler.
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.init()
	if r.Method == http.MethodGet && r.URL.Host == "" && r.URL.Path == "/healthz" {
		w.WriteHeader(http.StatusOK)
		return
	}
	id, secret, ok := parseProxyAuth(r)
	if !ok {
		p.deny(r.Context(), w, verdict{status: http.StatusProxyAuthRequired, reason: "bad_credentials"})
		return
	}
	if r.Method == http.MethodConnect {
		p.connect(w, r, id, secret)
		return
	}
	p.forward(w, r, id, secret)
}

var hopHeaders = []string{"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade"}

type countReader struct {
	io.ReadCloser
	n int64
}

func (c *countReader) Read(b []byte) (int, error) {
	n, err := c.ReadCloser.Read(b)
	c.n += int64(n)
	return n, err
}

// badRequest answers a malformed target. The credentials are verified first so only an
// authenticated sandbox can leave an event; if they cannot be verified (bad secret or firewall
// failure) nothing is reported. The event never halts the run.
func (p *Proxy) badRequest(w http.ResponseWriter, r *http.Request, id, secret, raw string) {
	_, err := p.authorize(r.Context(), id, secret, "-", 0)
	switch {
	case errors.Is(err, ErrBadCredentials):
		p.deny(r.Context(), w, verdict{status: http.StatusProxyAuthRequired, reason: "bad_credentials"})
		return
	case err != nil:
		http.Error(w, "firewall_unavailable", http.StatusBadGateway)
		return
	}
	p.report(r.Context(), Event{SandboxID: id, Host: cleanHost(raw), Port: 0, Allowed: false, Reason: ReasonBadRequest})
	http.Error(w, ReasonBadRequest, http.StatusBadRequest)
}

// cleanHost makes a client-supplied target storable: valid UTF-8, no NUL, at most 255 bytes cut
// on a rune boundary.
func cleanHost(raw string) string {
	raw = strings.ReplaceAll(strings.ToValidUTF8(raw, "?"), "\x00", "?")
	if len(raw) <= 255 {
		return raw
	}
	cut := 255
	for cut > 0 && !utf8.RuneStart(raw[cut]) {
		cut--
	}
	return raw[:cut]
}

func (p *Proxy) forward(w http.ResponseWriter, r *http.Request, id, secret string) {
	if r.URL.Host == "" || r.URL.Scheme != "http" {
		p.badRequest(w, r, id, secret, r.URL.Scheme+"://"+r.URL.Host)
		return
	}
	host, port, err := splitTarget(r.URL.Host, "80")
	if err != nil {
		p.badRequest(w, r, id, secret, r.URL.Host)
		return
	}
	v := p.check(r.Context(), id, secret, host, port)
	if v.status != 0 {
		p.deny(r.Context(), w, v)
		return
	}
	out := r.Clone(context.WithValue(r.Context(), dialKey{}, v.addr))
	out.RequestURI = ""
	// The upstream sees exactly the host:port that was authorized, never the client's spelling
	// (trailing dots, case): a backend routing on Host must not be handed a different name.
	canonical := net.JoinHostPort(host, strconv.Itoa(port))
	out.Host, out.URL.Host = canonical, canonical
	for _, h := range hopHeaders {
		out.Header.Del(h)
	}
	body := &countReader{ReadCloser: r.Body}
	out.Body = body
	resp, err := p.tr.RoundTrip(out)
	if err != nil {
		p.report(r.Context(), Event{SandboxID: id, Host: host, Port: port, Allowed: true, BytesOut: body.n, Reason: "upstream_failed"})
		http.Error(w, "upstream unavailable", http.StatusBadGateway)
		return
	}
	defer func() { _ = resp.Body.Close() }()
	for _, h := range hopHeaders {
		resp.Header.Del(h)
	}
	for k, vs := range resp.Header {
		for _, val := range vs {
			w.Header().Add(k, val)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
	p.report(r.Context(), Event{SandboxID: id, Host: host, Port: port, Allowed: true, BytesOut: body.n, Reason: "allowed"})
}

func (p *Proxy) connect(w http.ResponseWriter, r *http.Request, id, secret string) {
	host, port, err := splitTarget(r.Host, "443")
	if err != nil {
		p.badRequest(w, r, id, secret, r.Host)
		return
	}
	v := p.check(r.Context(), id, secret, host, port)
	if v.status != 0 {
		p.deny(r.Context(), w, v)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "cannot hijack", http.StatusInternalServerError)
		return
	}
	client, rw, err := hj.Hijack()
	if err != nil {
		return
	}
	defer func() { _ = client.Close() }()
	if _, err := client.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		return
	}
	// Anything the client already sent sits in rw.Reader; sniff through it.
	src := &bufConn{Conn: client, r: rw.Reader}
	sni, hello, err := sniffSNI(src, sniffWait)
	if err != nil || sni == "" || normHost(sni) != host {
		reason := "sni_mismatch"
		if err != nil {
			reason = "no_tls_clienthello"
		} else if sni == "" {
			reason = "no_sni"
		}
		p.report(r.Context(), Event{SandboxID: id, Host: host, Port: port, Allowed: false, Reason: reason})
		return
	}
	up, err := p.dial(r.Context(), "tcp", v.addr)
	if err != nil {
		p.report(r.Context(), Event{SandboxID: id, Host: host, Port: port, Allowed: true, Reason: "dial_failed"})
		return
	}
	defer func() { _ = up.Close() }()
	if _, err := up.Write(hello); err != nil {
		return
	}
	sent := int64(len(hello))
	done := make(chan int64, 1)
	go func() {
		n, _ := io.Copy(up, src)
		_ = up.Close()
		done <- n
	}()
	_, _ = io.Copy(client, up)
	_ = client.Close()
	sent += <-done
	p.report(r.Context(), Event{SandboxID: id, Host: host, Port: port, Allowed: true, BytesOut: sent, Reason: "allowed"})
}

// bufConn reads through a bufio.Reader that may already hold client bytes.
type bufConn struct {
	net.Conn
	r io.Reader
}

func (b *bufConn) Read(p []byte) (int, error) { return b.r.Read(p) }
