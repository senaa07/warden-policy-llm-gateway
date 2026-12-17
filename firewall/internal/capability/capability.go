// Package capability mints and verifies per-run capability tokens (spec 7.4, FR-02) and
// implements run end and the kill switch (spec 12.3).
//
// Revocation is one Redis key per jti, warden:revoked_jti:<jti>, expiring with the token, plus the
// agent-level set warden:revoked_agent (kill switch). Both are checked on every call with no
// cache (the pipeline also refuses tokens of ended runs): a Redis failure denies (CAPABILITY_REVOKED_UNKNOWN), it never allows.
package capability

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
)

const (
	// TTL is how long a capability token lives.
	TTL = 15 * time.Minute

	// RevokedJTIPrefix prefixes one Redis key per revoked jti ("warden:revoked_jti:<jti>"). Each key
	// expires with its token (see revokedTTL), so revocations never accumulate.
	RevokedJTIPrefix = "warden:revoked_jti:"
	// minRevokedTTL keeps a key alive a few seconds even for a token about to expire (clock skew
	// between the firewall and Redis must not reopen a just-revoked token).
	minRevokedTTL = 5 * time.Second

	// RevokedAgents is the Redis set of agents hit by the kill switch. Verify denies every token
	// of a member, so the kill switch does not depend on enumerating the agent's tokens. A future
	// "unsuspend" operation MUST SREM the agent here, or the agent stays dead (fail closed).
	RevokedAgents = "warden:revoked_agent"

	callsTTL = 24 * time.Hour
)

// Error codes returned by Verify.
const (
	CodeInvalid        = "CAPABILITY_INVALID"
	CodeRevoked        = "CAPABILITY_REVOKED"
	CodeRevokedUnknown = "CAPABILITY_REVOKED_UNKNOWN"
	CodeBudgetExceeded = "BUDGET_EXCEEDED"
)

// Error is a Verify failure carrying a policy decision reason code.
type Error struct {
	Code string
	Err  error
}

func (e *Error) Error() string {
	if e.Err == nil {
		return e.Code
	}
	return e.Code + ": " + e.Err.Error()
}

func (e *Error) Unwrap() error { return e.Err }

// CodeOf returns the Error code in err's chain, or "".
func CodeOf(err error) string {
	var ce *Error
	if errors.As(err, &ce) {
		return ce.Code
	}
	return ""
}

// Claims are the capability token claims (spec 7.4). exp, jti come from RegisteredClaims.
type Claims struct {
	RunID        string         `json:"run_id"`
	AgentID      string         `json:"agent_id"`
	UserID       string         `json:"user_id"`
	Tools        []string       `json:"tools"`
	Constraints  map[string]any `json:"constraints"`
	MaxToolCalls int            `json:"max_tool_calls"`
	MaxCostUSD   float64        `json:"max_cost_usd"`
	BundleSHA    string         `json:"bundle_sha"`
	jwt.RegisteredClaims
}

// ParseKey decodes WARDEN_CAPABILITY_SIGNING_KEY: base64 of a raw 32-byte Ed25519 seed.
func ParseKey(b64 string) (ed25519.PrivateKey, error) {
	seed, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, fmt.Errorf("capability signing key: not base64: %w", err)
	}
	if len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("capability signing key: want %d-byte Ed25519 seed, got %d bytes", ed25519.SeedSize, len(seed))
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// Service signs and verifies capability tokens against Redis revocation state.
type Service struct {
	Key   ed25519.PrivateKey
	Redis *redis.Client
	// Now is the clock; nil means time.Now.
	Now func() time.Time
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// Mint signs claims with a fresh jti and the standard 15 minute expiry, and returns the token.
func (s *Service) Mint(c Claims) (string, Claims, error) {
	return s.MintUntil(c, time.Time{})
}

// MintUntil is Mint with an expiry that never passes notAfter (zero: no bound beyond the TTL).
func (s *Service) MintUntil(c Claims, notAfter time.Time) (string, Claims, error) {
	jti, err := newJTI()
	if err != nil {
		return "", Claims{}, err
	}
	now := s.now()
	exp := now.Add(TTL)
	if !notAfter.IsZero() && notAfter.Before(exp) {
		exp = notAfter
	}
	c.RegisteredClaims = jwt.RegisteredClaims{
		ID:        jti,
		IssuedAt:  jwt.NewNumericDate(now),
		ExpiresAt: jwt.NewNumericDate(exp),
	}
	tok, err := jwt.NewWithClaims(jwt.SigningMethodEdDSA, c).SignedString(s.Key)
	if err != nil {
		return "", Claims{}, fmt.Errorf("capability: sign: %w", err)
	}
	return tok, c, nil
}

func newJTI() (string, error) {
	// uuid.NewRandom reads crypto/rand; failing closed beats a predictable jti.
	u, err := uuid.NewRandom()
	if err != nil {
		return "", fmt.Errorf("capability: jti: %w", err)
	}
	return "cap_" + u.String(), nil
}

// ErrRedis marks failures talking to Redis (revocation state), as opposed to Postgres.
var ErrRedis = errors.New("capability: redis unavailable")

// Verify is S1: signature, expiry, run binding, revocation (jti and agent), then the per-run
// call budget. It increments the run's call counter, so call it exactly once per tool call.
// Every attempt that passes revocation counts against max_tool_calls, including calls a later
// stage (S2-S6) denies: the budget limits attempts, not successes (design 6.2).
func (s *Service) Verify(ctx context.Context, token, runID string) (Claims, error) {
	return s.verify(ctx, token, runID, true)
}

// Check is Verify without the call budget: signature, expiry, run binding and revocation only. It
// is for follow-up requests of an already counted call (posting an external tool's result).
func (s *Service) Check(ctx context.Context, token, runID string) (Claims, error) {
	return s.verify(ctx, token, runID, false)
}

func (s *Service) verify(ctx context.Context, token, runID string, count bool) (Claims, error) {
	var c Claims
	_, err := jwt.ParseWithClaims(token, &c,
		func(*jwt.Token) (any, error) { return s.Key.Public(), nil },
		jwt.WithValidMethods([]string{"EdDSA"}),
		jwt.WithExpirationRequired(),
		jwt.WithTimeFunc(s.now),
	)
	if err != nil {
		return Claims{}, &Error{Code: CodeInvalid, Err: err}
	}
	if c.RunID == "" || c.RunID != runID {
		return Claims{}, &Error{Code: CodeInvalid, Err: errors.New("token is not bound to this run")}
	}
	if c.ID == "" || c.MaxToolCalls <= 0 {
		return Claims{}, &Error{Code: CodeInvalid, Err: errors.New("token lacks jti or call limit")}
	}
	pipe0 := s.Redis.Pipeline()
	jtiRevoked := pipe0.Exists(ctx, RevokedJTIPrefix+c.ID)
	agentRevoked := pipe0.SIsMember(ctx, RevokedAgents, c.AgentID)
	if _, err := pipe0.Exec(ctx); err != nil {
		return Claims{}, &Error{Code: CodeRevokedUnknown, Err: err}
	}
	if jtiRevoked.Val() > 0 || agentRevoked.Val() {
		return Claims{}, &Error{Code: CodeRevoked}
	}
	if !count {
		return c, nil
	}
	key := "warden:run:" + runID + ":calls"
	pipe := s.Redis.TxPipeline()
	incr := pipe.Incr(ctx, key)
	pipe.Expire(ctx, key, callsTTL)
	if _, err := pipe.Exec(ctx); err != nil {
		return Claims{}, &Error{Code: CodeRevokedUnknown, Err: err}
	}
	if n := incr.Val(); n > int64(c.MaxToolCalls) {
		return Claims{}, &Error{Code: CodeBudgetExceeded, Err: errors.New("tool call " + strconv.FormatInt(n, 10) + " exceeds limit " + strconv.Itoa(c.MaxToolCalls))}
	}
	return c, nil
}

// Revoked names a token to revoke and when it expires on its own.
type Revoked struct {
	JTI       string
	ExpiresAt time.Time
}

// revokedTTL is how long a revocation key must live: the token's remaining lifetime, at least
// minRevokedTTL and at most TTL (a token never lives longer than that).
func (s *Service) revokedTTL(exp time.Time) time.Duration {
	return min(max(exp.Sub(s.now())+minRevokedTTL, minRevokedTTL), TTL+minRevokedTTL)
}

// Revoke writes one Redis key per jti, expiring with the token. Callers do this before updating
// Postgres so the kill takes effect immediately and a Postgres failure still leaves the tokens dead.
func (s *Service) Revoke(ctx context.Context, tokens []Revoked) error {
	if len(tokens) == 0 {
		return nil
	}
	pipe := s.Redis.Pipeline()
	for _, t := range tokens {
		pipe.Set(ctx, RevokedJTIPrefix+t.JTI, "1", s.revokedTTL(t.ExpiresAt))
	}
	if _, err := pipe.Exec(ctx); err != nil {
		return fmt.Errorf("%w: revoke jtis: %w", ErrRedis, err)
	}
	return nil
}

// RestoreAgentKey removes the agent from the revoked-agent set. Tokens revoked by the kill switch
// keep their own revoked-jti keys, so they stay dead.
func (s *Service) RestoreAgentKey(ctx context.Context, agentID string) error {
	if err := s.Redis.SRem(ctx, RevokedAgents, agentID).Err(); err != nil {
		return fmt.Errorf("%w: restore agent: %w", ErrRedis, err)
	}
	return nil
}

// RevokeAgentKey adds the agent to the revoked-agent set (kill switch, S1 checks it).
func (s *Service) RevokeAgentKey(ctx context.Context, agentID string) error {
	if err := s.Redis.SAdd(ctx, RevokedAgents, agentID).Err(); err != nil {
		return fmt.Errorf("%w: revoke agent: %w", ErrRedis, err)
	}
	return nil
}
