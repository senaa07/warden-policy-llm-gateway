package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	"github.com/senaa07/warden/firewall/internal/auth"
	"github.com/senaa07/warden/firewall/internal/httpx"
)

const (
	callerName     = "cli"
	audience       = "firewall"
	requestTimeout = 30 * time.Second
	maxResponse    = 8 << 20
)

// apiError is a non-2xx answer of the firewall.
type apiError struct {
	Status  int
	Code    string
	Message string
}

func (e *apiError) Error() string {
	if e.Code == "" {
		return fmt.Sprintf("HTTP %d: %s", e.Status, e.Message)
	}
	return fmt.Sprintf("%s: %s (HTTP %d)", e.Code, e.Message, e.Status)
}

// call sends one authenticated request. asPrincipal=true adds X-Warden-Principal and requires
// --as. A 2xx body is returned; any other status is an *apiError.
func (a *app) call(method, path string, query url.Values, body any, asPrincipal bool) ([]byte, error) {
	secret := a.env("WARDEN_SERVICE_SECRET_CLI")
	if secret == "" {
		return nil, &configError{"WARDEN_SERVICE_SECRET_CLI is not set (process env, .env or env.example)"}
	}
	if asPrincipal && a.principal == "" {
		return nil, usagef("this command needs --as <principal> (or WARDEN_PRINCIPAL)")
	}
	tok, err := auth.Mint([]byte(secret), callerName, audience, a.now())
	if err != nil {
		return nil, fmt.Errorf("mint service token: %w", err)
	}
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, fmt.Errorf("encode request: %w", err)
		}
		rd = bytes.NewReader(b)
	}
	u := a.url + path
	if len(query) > 0 {
		u += "?" + query.Encode()
	}
	ctx, cancel := context.WithTimeout(context.Background(), requestTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, u, rd) //nolint:gosec // G704: the host is the operator-configured firewall URL; only path segments come from arguments, and they are escaped
	if err != nil {
		return nil, &configError{fmt.Sprintf("bad firewall url %q: %v", a.url, err)}
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	if asPrincipal {
		req.Header.Set("X-Warden-Principal", a.principal)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := a.http.Do(req) //nolint:gosec // G704: the operator chooses the firewall URL
	if err != nil {
		return nil, &configError{fmt.Sprintf("firewall unreachable at %s: %v", a.url, err)}
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse))
	if err != nil {
		return nil, fmt.Errorf("reading the firewall response (HTTP %d): %w", resp.StatusCode, err)
	}
	if resp.StatusCode/100 == 2 {
		return raw, nil
	}
	var eb httpx.ErrorBody
	if json.Unmarshal(raw, &eb) != nil || eb.Code == "" {
		return nil, &apiError{Status: resp.StatusCode, Message: string(bytes.TrimSpace(raw))}
	}
	return nil, &apiError{Status: resp.StatusCode, Code: eb.Code, Message: eb.Message}
}

// printJSON writes raw re-indented; a body that is not JSON is written as it came.
func (a *app) printJSON(raw []byte) {
	var buf bytes.Buffer
	if json.Indent(&buf, raw, "", "  ") != nil {
		_, _ = a.out.Write(raw)
		return
	}
	buf.WriteByte('\n')
	_, _ = a.out.Write(buf.Bytes())
}
