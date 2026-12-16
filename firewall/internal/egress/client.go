package egress

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"
)

// ErrBadCredentials means the firewall does not know the sandbox or the secret is wrong.
var ErrBadCredentials = errors.New("egress: bad sandbox credentials")

// AuthRequest is the body of POST /v1/egress/authorize.
type AuthRequest struct {
	SandboxID string `json:"sandbox_id"`
	Secret    string `json:"secret"`
	Host      string `json:"host"`
	Port      int    `json:"port"`
}

// AuthResult is the firewall's answer: whether host:port is allowed and the sandbox's allowlist.
type AuthResult struct {
	Allowed   bool     `json:"allowed"`
	Allowlist []string `json:"allowlist"`
}

// Event is the body of POST /v1/egress/events.
type Event struct {
	SandboxID string `json:"sandbox_id"`
	Host      string `json:"host"`
	Port      int    `json:"port"`
	Allowed   bool   `json:"allowed"`
	BytesOut  int64  `json:"bytes_out"`
	Reason    string `json:"reason"`
}

// Firewall is what the proxy needs from the firewall.
type Firewall interface {
	Authorize(ctx context.Context, r AuthRequest) (AuthResult, error)
	Report(ctx context.Context, e Event) error
}

// FirewallClient calls the firewall's /v1/egress routes with a service token.
type FirewallClient struct {
	BaseURL string
	Mint    func() (string, error)
	HTTP    *http.Client
}

func (c *FirewallClient) post(ctx context.Context, path string, in, out any) (int, error) {
	body, err := json.Marshal(in)
	if err != nil {
		return 0, err
	}
	tok, err := c.Mint()
	if err != nil {
		return 0, fmt.Errorf("mint service token: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+path, bytes.NewReader(body)) //nolint:gosec // G704: BaseURL is operator configuration
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	hc := c.HTTP
	if hc == nil {
		hc = http.DefaultClient
	}
	resp, err := hc.Do(req) //nolint:gosec // G704: BaseURL is operator configuration
	if err != nil {
		return 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode == http.StatusOK && out != nil {
		if err := json.Unmarshal(raw, out); err != nil {
			return resp.StatusCode, fmt.Errorf("decode %s: %w", path, err)
		}
	}
	return resp.StatusCode, nil
}

// Authorize implements Firewall. Neither the request nor its secret is ever logged here.
func (c *FirewallClient) Authorize(ctx context.Context, r AuthRequest) (AuthResult, error) {
	var res AuthResult
	code, err := c.post(ctx, "/v1/egress/authorize", r, &res)
	switch {
	case err != nil:
		return AuthResult{}, err
	case code == http.StatusUnauthorized:
		return AuthResult{}, ErrBadCredentials
	case code != http.StatusOK:
		return AuthResult{}, fmt.Errorf("authorize: firewall answered %d", code)
	}
	return res, nil
}

// Report implements Firewall.
func (c *FirewallClient) Report(ctx context.Context, e Event) error {
	code, err := c.post(ctx, "/v1/egress/events", e, nil)
	if err != nil {
		return err
	}
	if code != http.StatusOK && code != http.StatusNoContent {
		return fmt.Errorf("report: firewall answered %d", code)
	}
	return nil
}
