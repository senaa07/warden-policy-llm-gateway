// Package broker mints the per-call credential the firewall hands to a tool server. Tool servers
// never see the user's, the agent's or the capability token: only this short-lived credential
// scoped to one tool and attributed to the acting user's mailbox (design 6.3, ADR-013).
package broker

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// TTL is how long a credential is valid.
const TTL = 60 * time.Second

// ParseKey decodes WARDEN_BROKER_SIGNING_KEY: base64 of a raw 32-byte Ed25519 seed (the format
// the Python tool servers' TOOLS_DEV_SIGNING_KEY uses).
func ParseKey(b64 string) (ed25519.PrivateKey, error) {
	seed, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, fmt.Errorf("broker signing key: not base64: %w", err)
	}
	if len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("broker signing key: want %d-byte Ed25519 seed, got %d bytes", ed25519.SeedSize, len(seed))
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// Broker signs tool credentials.
type Broker struct {
	Key ed25519.PrivateKey
	// Now is the clock; nil means time.Now.
	Now func() time.Time
}

// Mint returns an EdDSA credential: sub = the user's mailbox, scope = the exact tool (<server>.<mcp_tool>), call = the
// tool call id (a tool with a side effect uses it as its idempotency key), exp = now + 60 s, and a random jti. Nothing
// else is in the token.
func (b *Broker) Mint(user, scope, call string) (string, error) {
	if user == "" || scope == "" || call == "" {
		return "", errors.New("broker: user, scope and call are required")
	}
	if len(b.Key) != ed25519.PrivateKeySize {
		return "", errors.New("broker: no signing key")
	}
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("broker: jti: %w", err) // fail closed: never a predictable jti
	}
	now := time.Now()
	if b.Now != nil {
		now = b.Now()
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodEdDSA, jwt.MapClaims{
		"sub":   user,
		"scope": scope,
		"call":  call,
		"exp":   now.Add(TTL).Unix(),
		"jti":   hex.EncodeToString(raw[:]),
	})
	s, err := tok.SignedString(b.Key)
	if err != nil {
		return "", fmt.Errorf("broker: sign: %w", err)
	}
	return s, nil
}
