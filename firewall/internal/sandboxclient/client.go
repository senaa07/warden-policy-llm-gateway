// Package sandboxclient is the firewall's client of the sandbox manager: it asks for a per-run
// sandbox endpoint for a tool server and releases a run's sandboxes.
package sandboxclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/senaa07/warden/firewall/internal/mcpclient"
)

// ErrUnavailable wraps every manager error and connection failure: the sandbox could not be
// provided, which is an infrastructure outcome (never a verdict on the tool).
var ErrUnavailable = errors.New("sandboxclient: sandbox unavailable")

const (
	maxBody        = 1 << 20
	defaultTimeout = 60 * time.Second // a sandbox start can take a while
)

// Client talks to the sandbox manager with a short-lived service token per request.
type Client struct {
	BaseURL string
	Mint    func() (string, error)
	HTTP    *http.Client
}

func (c *Client) do(ctx context.Context, method, path string, body any) (int, []byte, error) {
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, rdr)
	if err != nil {
		return 0, nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	tok, err := c.Mint()
	if err != nil {
		return 0, nil, fmt.Errorf("%w: mint token: %w", ErrUnavailable, err)
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	hc := c.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: defaultTimeout}
	}
	resp, err := hc.Do(req) //nolint:gosec // G704: BaseURL is operator configuration (WARDEN_SANDBOXMGR_URL)
	if err != nil {
		return 0, nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return 0, nil, fmt.Errorf("%w: read response: %w", ErrUnavailable, err)
	}
	return resp.StatusCode, b, nil
}

// apiErr builds the error for a non-success manager answer, keeping its machine code.
func apiErr(status int, body []byte) error {
	var e struct {
		Code string `json:"code"`
	}
	_ = json.Unmarshal(body, &e)
	return fmt.Errorf("%w: manager answered %d %s", ErrUnavailable, status, e.Code)
}

// Acquire returns the endpoint of the run's sandbox for server, starting it if needed. Always
// dial the returned endpoint; it is per sandbox and never derived from the server name.
func (c *Client) Acquire(ctx context.Context, runID, server string) (string, error) {
	status, b, err := c.do(ctx, http.MethodPost, "/v1/sandboxes", map[string]string{"run_id": runID, "server": server})
	if err != nil {
		return "", err
	}
	if status != http.StatusOK {
		return "", apiErr(status, b)
	}
	var out struct {
		Endpoint string `json:"endpoint"`
	}
	if err := json.Unmarshal(b, &out); err != nil || out.Endpoint == "" {
		return "", fmt.Errorf("%w: malformed manager response", ErrUnavailable)
	}
	return out.Endpoint, nil
}

// ReleaseRun destroys every sandbox of the run (idempotent).
func (c *Client) ReleaseRun(ctx context.Context, runID string) error {
	status, b, err := c.do(ctx, http.MethodDelete, "/v1/runs/"+url.PathEscape(runID), nil)
	if err != nil {
		return err
	}
	if status != http.StatusNoContent && status != http.StatusOK {
		return apiErr(status, b)
	}
	return nil
}

// Ready reports the manager's runtime and whether runsc is available.
func (c *Client) Ready(ctx context.Context) (runtime string, runscAvailable bool, err error) {
	status, b, err := c.do(ctx, http.MethodGet, "/readyz", nil)
	if err != nil {
		return "", false, err
	}
	if status != http.StatusOK {
		return "", false, apiErr(status, b)
	}
	var out struct {
		Runtime        string `json:"runtime"`
		RunscAvailable bool   `json:"runsc_available"`
	}
	if err := json.Unmarshal(b, &out); err != nil {
		return "", false, fmt.Errorf("%w: malformed readyz response", ErrUnavailable)
	}
	return out.Runtime, out.RunscAvailable, nil
}

// Transport returns a TransportFunc that acquires the run's sandbox and dials its endpoint.
func (c *Client) Transport() mcpclient.TransportFunc {
	return func(ctx context.Context, runID, server string) (mcp.Transport, error) {
		ep, err := c.Acquire(ctx, runID, server)
		if err != nil {
			return nil, err
		}
		if err := waitListening(ctx, ep); err != nil {
			return nil, err
		}
		return &mcp.StreamableClientTransport{Endpoint: ep}, nil
	}
}

// listenWait bounds how long a freshly started sandbox may take to accept connections: the
// manager returns once the container runs, which is before the tool server inside listens.
const listenWait = 20 * time.Second

func waitListening(ctx context.Context, endpoint string) error {
	u, err := url.Parse(endpoint)
	if err != nil || u.Host == "" {
		return fmt.Errorf("%w: bad endpoint %q", ErrUnavailable, endpoint)
	}
	host := u.Host
	if u.Port() == "" {
		host = net.JoinHostPort(u.Hostname(), "80")
	}
	ctx, cancel := context.WithTimeout(ctx, listenWait)
	defer cancel()
	var d net.Dialer
	for {
		conn, err := d.DialContext(ctx, "tcp", host)
		if err == nil {
			_ = conn.Close()
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("%w: sandbox did not start listening: %w", ErrUnavailable, err)
		case <-time.After(150 * time.Millisecond):
		}
	}
}
