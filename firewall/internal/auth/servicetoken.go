// Package auth implements service-to-service authentication (S0): short-lived
// HS256 JWTs where iss == sub == caller and aud == callee.
package auth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/senaa07/warden/firewall/internal/httpx"
)

const (
	tokenTTL = 60 * time.Second
	leeway   = 5 * time.Second
)

type ctxKey struct{}

// Verifier validates service tokens addressed to Audience.
type Verifier struct {
	Secret   []byte
	Audience string
	// Now is the clock; nil means time.Now.
	Now func() time.Time
}

// Mint issues a service token from caller to audience valid for 60 seconds.
func Mint(secret []byte, caller, audience string, now time.Time) (string, error) {
	claims := jwt.RegisteredClaims{
		Issuer:    caller,
		Subject:   caller,
		Audience:  jwt.ClaimStrings{audience},
		IssuedAt:  jwt.NewNumericDate(now),
		ExpiresAt: jwt.NewNumericDate(now.Add(tokenTTL)),
	}
	return jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(secret)
}

// Verify checks raw and returns the calling service name.
func (v Verifier) Verify(raw string) (string, error) {
	now := v.Now
	if now == nil {
		now = time.Now
	}
	var claims jwt.RegisteredClaims
	_, err := jwt.ParseWithClaims(raw, &claims,
		func(*jwt.Token) (any, error) { return v.Secret, nil },
		jwt.WithValidMethods([]string{"HS256"}),
		jwt.WithAudience(v.Audience),
		jwt.WithExpirationRequired(),
		jwt.WithLeeway(leeway),
		jwt.WithTimeFunc(now),
	)
	if err != nil {
		return "", fmt.Errorf("invalid service token: %w", err)
	}
	if claims.Subject == "" || claims.Subject != claims.Issuer {
		return "", errors.New("invalid service token: iss and sub must match and be set")
	}
	return claims.Subject, nil
}

// Middleware rejects requests without a valid bearer token and stores the
// caller in the request context.
func (v Verifier) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || raw == "" {
			httpx.WriteError(w, http.StatusUnauthorized, "UNAUTHENTICATED", "missing bearer token")
			return
		}
		caller, err := v.Verify(raw)
		if err != nil {
			httpx.WriteError(w, http.StatusUnauthorized, "UNAUTHENTICATED", "invalid service token")
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, caller)))
	})
}

// Caller returns the authenticated caller stored by Middleware, or "".
func Caller(ctx context.Context) string {
	s, _ := ctx.Value(ctxKey{}).(string)
	return s
}

// WithCaller returns ctx carrying caller, as Middleware does after verifying a token (for tests
// that mount handlers without the middleware).
func WithCaller(ctx context.Context, caller string) context.Context {
	return context.WithValue(ctx, ctxKey{}, caller)
}
