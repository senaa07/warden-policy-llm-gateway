package auth_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/senaa07/warden/firewall/internal/auth"
)

var secret = []byte("test-secret")

func TestVerify(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	v := auth.Verifier{Secret: secret, Audience: "firewall", Now: func() time.Time { return now }}

	mint := func(t *testing.T, sec []byte, aud string, at time.Time) string {
		t.Helper()
		tok, err := auth.Mint(sec, "api", aud, at)
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	noneTok, err := jwt.NewWithClaims(jwt.SigningMethodNone, jwt.RegisteredClaims{
		Issuer: "api", Subject: "api", Audience: jwt.ClaimStrings{"firewall"},
		ExpiresAt: jwt.NewNumericDate(now.Add(time.Minute)),
	}).SignedString(jwt.UnsafeAllowNoneSignatureType)
	if err != nil {
		t.Fatal(err)
	}

	signed := func(t *testing.T, m jwt.SigningMethod, c jwt.RegisteredClaims) string {
		t.Helper()
		tok, err := jwt.NewWithClaims(m, c).SignedString(secret)
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	base := func() jwt.RegisteredClaims {
		return jwt.RegisteredClaims{
			Issuer: "api", Subject: "api", Audience: jwt.ClaimStrings{"firewall"},
			ExpiresAt: jwt.NewNumericDate(now.Add(time.Minute)),
		}
	}
	mismatch := base()
	mismatch.Subject = "other"
	noSub := base()
	noSub.Subject, noSub.Issuer = "", ""
	noExp := base()
	noExp.ExpiresAt = nil

	tests := []struct {
		name    string
		token   string
		wantErr bool
	}{
		{"valid", mint(t, secret, "firewall", now), false},
		{"wrong audience", mint(t, secret, "gateway", now), true},
		{"expired", mint(t, secret, "firewall", now.Add(-66*time.Second)), true},
		{"within leeway", mint(t, secret, "firewall", now.Add(-64*time.Second)), false},
		{"wrong secret", mint(t, []byte("other"), "firewall", now), true},
		{"alg none", noneTok, true},
		{"garbage", "not-a-jwt", true},
		{"iss != sub", signed(t, jwt.SigningMethodHS256, mismatch), true},
		{"empty sub", signed(t, jwt.SigningMethodHS256, noSub), true},
		{"no exp", signed(t, jwt.SigningMethodHS256, noExp), true},
		{"HS384", signed(t, jwt.SigningMethodHS384, base()), true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			caller, err := v.Verify(tt.token)
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
			if !tt.wantErr && caller != "api" {
				t.Fatalf("caller = %q, want api", caller)
			}
		})
	}
}

// Per-caller keys: a token signed with the egress key that claims to be api is refused.
func TestVerifyPerCallerKeys(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	egressKey := []byte("egress-secret")
	v := auth.Verifier{
		Secrets:  map[string][]byte{"api": secret, "egress": egressKey},
		Audience: "firewall", Now: func() time.Time { return now },
	}
	asAPI, _ := auth.Mint(egressKey, "api", "firewall", now)
	if _, err := v.Verify(asAPI); err == nil {
		t.Fatal("a token signed with the egress key was accepted as api")
	}
	unknown, _ := auth.Mint(egressKey, "sandboxmgr", "firewall", now)
	if _, err := v.Verify(unknown); err == nil {
		t.Fatal("a caller with no key was accepted")
	}
	own, _ := auth.Mint(egressKey, "egress", "firewall", now)
	if caller, err := v.Verify(own); err != nil || caller != "egress" {
		t.Fatalf("caller = %q, err = %v", caller, err)
	}
}

func TestMiddleware(t *testing.T) {
	now := time.Now()
	v := auth.Verifier{Secret: secret, Audience: "firewall", Now: func() time.Time { return now }}
	h := v.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(auth.Caller(r.Context())))
	}))

	t.Run("missing header", func(t *testing.T) {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("status = %d", rec.Code)
		}
		if !strings.Contains(rec.Body.String(), `"code":"UNAUTHENTICATED"`) {
			t.Fatalf("body = %s", rec.Body)
		}
	})
	for name, header := range map[string]string{
		"empty bearer":  "Bearer ",
		"wrong scheme":  "Basic xyz",
		"invalid token": "Bearer not-a-jwt",
	} {
		t.Run(name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.Header.Set("Authorization", header)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), `"code":"UNAUTHENTICATED"`) {
				t.Fatalf("status=%d body=%s", rec.Code, rec.Body)
			}
		})
	}
	t.Run("valid", func(t *testing.T) {
		tok, _ := auth.Mint(secret, "api", "firewall", now)
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || rec.Body.String() != "api" {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body)
		}
	})
}
