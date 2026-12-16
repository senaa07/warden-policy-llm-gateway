// Package egress is the Warden egress proxy: the only route out of tool-egress sandboxes. It
// authorizes every request with the firewall, resolves DNS itself, refuses private destinations
// and reports each attempt back to the firewall.
package egress

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"
)

// Resolver resolves a hostname to addresses. It is injectable for tests.
type Resolver func(ctx context.Context, host string) ([]netip.Addr, error)

// DefaultResolver uses the system resolver (Docker DNS inside compose).
func DefaultResolver(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

var deniedPrefixes = mustPrefixes(
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
	"172.16.0.0/12", "192.168.0.0/16", "::1/128", "fc00::/7", "fe80::/10",
)

func mustPrefixes(s ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(s))
	for i, p := range s {
		out[i] = netip.MustParsePrefix(p)
	}
	return out
}

// ParsePrefixes parses a comma-separated CIDR list ("" gives none).
func ParsePrefixes(s string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, f := range strings.Split(s, ",") {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		p, err := netip.ParsePrefix(f)
		if err != nil {
			return nil, fmt.Errorf("cidr %q: %w", f, err)
		}
		out = append(out, p)
	}
	return out, nil
}

// isDenied reports whether a destination address is private, loopback, link-local, metadata,
// unspecified or multicast.
func isDenied(a netip.Addr) bool {
	a = a.Unmap()
	if a.IsUnspecified() || a.IsMulticast() {
		return true
	}
	for _, p := range deniedPrefixes {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// pick validates every resolved address and returns the one to dial. An address in a denied range
// is refused unless the requested host is that literal address (the allowlist entry names it
// exactly) or the address is inside fakeWorld (the compose network that holds the fake internet).
func pick(host string, addrs []netip.Addr, fakeWorld []netip.Prefix) (netip.Addr, error) {
	if len(addrs) == 0 {
		return netip.Addr{}, errors.New("no addresses")
	}
	literal := false
	if a, err := netip.ParseAddr(host); err == nil {
		literal = a.Unmap() == addrs[0].Unmap()
	}
	for _, a := range addrs {
		if !isDenied(a) || literal {
			continue
		}
		inFake := false
		for _, p := range fakeWorld {
			if p.Contains(a.Unmap()) {
				inFake = true
			}
		}
		if !inFake {
			return netip.Addr{}, fmt.Errorf("%s resolves to a private address", host)
		}
	}
	return addrs[0].Unmap(), nil
}

// recConn records what the TLS stack reads so the ClientHello can be replayed upstream.
type recConn struct {
	net.Conn
	buf bytes.Buffer
}

func (c *recConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.buf.Write(p[:n])
	return n, err
}

// Writes are discarded: the proxy never answers the handshake.
func (c *recConn) Write(p []byte) (int, error) { return len(p), nil }

var errSniffed = errors.New("sniffed")

// sniffSNI reads a TLS ClientHello from r and returns its server name plus the bytes consumed.
func sniffSNI(r net.Conn, timeout time.Duration) (sni string, consumed []byte, err error) {
	_ = r.SetReadDeadline(time.Now().Add(timeout))
	defer func() { _ = r.SetReadDeadline(time.Time{}) }()
	rec := &recConn{Conn: r}
	cfg := &tls.Config{GetConfigForClient: func(ci *tls.ClientHelloInfo) (*tls.Config, error) {
		sni = ci.ServerName
		return nil, errSniffed
	}}
	herr := tls.Server(rec, cfg).Handshake()
	if !errors.Is(herr, errSniffed) {
		return "", nil, fmt.Errorf("not a TLS ClientHello: %w", herr)
	}
	return sni, rec.buf.Bytes(), nil
}

func normHost(h string) string { return strings.TrimSuffix(strings.ToLower(h), ".") }
