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

	"github.com/senaa07/warden/firewall/internal/codes"
	"github.com/senaa07/warden/firewall/internal/mcpclient"
)

// ErrUnavailable wraps every manager error and connection failure: the sandbox could not be
// provided, which is an infrastructure outcome (never a verdict on the tool).
var ErrUnavailable = errors.New("sandboxclient: sandbox unavailable")

// ErrReplyLost is an ErrUnavailable where the manager may have acted: the request may have reached
// it, but no usable answer came back.
var ErrReplyLost = fmt.Errorf("%w: reply lost", ErrUnavailable)

const (
	maxBody        = 1 << 20
	maxExecBody    = 96 << 20 // exec answers: 2 MiB of streams and 10 files of 5 MiB, base64
	execTimeout    = 150 * time.Second
	defaultTimeout = 60 * time.Second // a sandbox start can take a while
)

// Client talks to the sandbox manager with a short-lived service token per request.
type Client struct {
	BaseURL string
	Mint    func() (string, error)
	HTTP    *http.Client
}

func (c *Client) do(ctx context.Context, method, path string, body any) (int, []byte, error) {
	return c.doWith(ctx, method, path, body, maxBody, defaultTimeout)
}

// doWith is do with its own response limit and timeout (exec answers carry files; the code runs up to a minute).
func (c *Client) doWith(ctx context.Context, method, path string, body any, limit int64, timeout time.Duration) (int, []byte, error) {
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
		hc = &http.Client{Timeout: timeout}
	}
	resp, err := hc.Do(req) //nolint:gosec // G704: BaseURL is operator configuration (WARDEN_SANDBOXMGR_URL)
	if err != nil {
		var op *net.OpError
		if errors.As(err, &op) && op.Op == "dial" { // no connection: nothing was sent
			return 0, nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
		}
		return 0, nil, fmt.Errorf("%w: %w", ErrReplyLost, err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return 0, nil, fmt.Errorf("%w: read response: %w", ErrReplyLost, err)
	}
	if int64(len(b)) > limit {
		return 0, nil, fmt.Errorf("%w: response larger than %d bytes", ErrReplyLost, limit)
	}
	return resp.StatusCode, b, nil
}

// apiErr builds the error for a non-success manager answer, keeping its machine code.
func apiErr(status int, body []byte) error {
	var e struct {
		Code string `json:"code"`
	}
	_ = json.Unmarshal(body, &e)
	if codes.Ran(e.Code) != "no" { // also an answer without a listed code
		return fmt.Errorf("%w: manager answered %d %s", ErrReplyLost, status, e.Code)
	}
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

// Touch tells the manager the run's sandbox for server is in use (it never starts one).
func (c *Client) Touch(ctx context.Context, runID, server string) error {
	status, b, err := c.do(ctx, http.MethodPost, "/v1/sandboxes/touch", map[string]string{"run_id": runID, "server": server})
	if err != nil {
		return err
	}
	if status != http.StatusNoContent && status != http.StatusOK {
		return apiErr(status, b)
	}
	return nil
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
		return &mcp.StreamableClientTransport{Endpoint: ep, HTTPClient: mcpclient.HTTPClient}, nil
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

// ExecInput is one input value passed to the code sandbox (bytes, base64).
type ExecInput struct {
	Name string `json:"name"`
	B64  string `json:"b64"`
}

// ExecFile is a file the code wrote to /work/out.
type ExecFile struct {
	Name string `json:"name"`
	B64  string `json:"b64"`
}

// ExecResult is the answer of an exec call. KilledReason is "", "timeout", "oom" or "pids".
type ExecResult struct {
	ExitCode     int        `json:"exit_code"`
	StdoutB64    string     `json:"stdout_b64"`
	StderrB64    string     `json:"stderr_b64"`
	Files        []ExecFile `json:"files"`
	Truncated    bool       `json:"truncated"`
	KilledReason string     `json:"killed_reason"`
}

// Exec runs code in a per-call sandbox with inputs at /in. The manager passes the bytes through;
// it never stores or logs them. Any manager error wraps ErrUnavailable.
func (c *Client) Exec(ctx context.Context, runID, callID, code string, inputs []ExecInput) (*ExecResult, error) {
	if inputs == nil {
		inputs = []ExecInput{}
	}
	status, b, err := c.doWith(ctx, http.MethodPost, "/v1/exec",
		map[string]any{"run_id": runID, "call_id": callID, "code": code, "inputs": inputs}, maxExecBody, execTimeout)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, apiErr(status, b)
	}
	var out ExecResult
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, fmt.Errorf("%w: malformed exec response", ErrReplyLost)
	}
	return &out, nil
}

// DebugExecResult is the answer of the manager's dev-only exec-in-sandbox route.
type DebugExecResult struct {
	ExitCode int    `json:"exit_code"`
	Stdout   string `json:"stdout"`
	Stderr   string `json:"stderr"`
}

// DebugExec runs argv inside the run's sandbox for server (dev-only; the manager answers 404
// unless WARDEN_DEV_SANDBOX_PROBES=1). Only the live sandbox suite uses it.
func (c *Client) DebugExec(ctx context.Context, runID, server string, argv []string) (*DebugExecResult, error) {
	status, b, err := c.do(ctx, http.MethodPost, "/v1/debug/exec", map[string]any{"run_id": runID, "server": server, "argv": argv})
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, apiErr(status, b)
	}
	var out DebugExecResult
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, fmt.Errorf("%w: malformed debug exec response", ErrUnavailable)
	}
	return &out, nil
}
