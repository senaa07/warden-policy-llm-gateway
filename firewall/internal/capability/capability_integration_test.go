//go:build integration

package capability

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/redis/go-redis/v9"

	"github.com/senaa07/warden/firewall/internal/testenv"
)

const testKey = "ry5yrOo3Lh1iXwSSnhOZzy85lWTbb1NgfNx3p3RveBQ="

func newService(t *testing.T) *Service {
	t.Helper()
	key, err := ParseKey(testKey)
	if err != nil {
		t.Fatal(err)
	}
	return &Service{Key: key, Redis: testenv.Redis(t)}
}

func mint(t *testing.T, s *Service, run string, maxCalls int) (string, Claims) {
	t.Helper()
	tok, c, err := s.Mint(Claims{RunID: run, AgentID: "agent:x", UserID: "user:x", Tools: []string{"a.b"}, MaxToolCalls: maxCalls, BundleSHA: "ab"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		s.Redis.Del(context.Background(), "warden:run:"+run+":calls")
		s.Redis.Del(context.Background(), RevokedJTIPrefix+c.ID)
		s.Redis.SRem(context.Background(), RevokedAgents, "agent:x")
	})
	return tok, c
}

func wantCode(t *testing.T, err error, code string) {
	t.Helper()
	if got := CodeOf(err); got != code {
		t.Fatalf("want %s, got %q (%v)", code, got, err)
	}
}

func TestVerifyBindingAndExpiry(t *testing.T) {
	s := newService(t)
	ctx := context.Background()
	tok, _ := mint(t, s, "run_capA", 5)
	if _, err := s.Verify(ctx, tok, "run_capA"); err != nil {
		t.Fatal(err)
	}
	_, err := s.Verify(ctx, tok, "run_capB")
	wantCode(t, err, CodeInvalid)
	_, err = s.Verify(ctx, tok+"x", "run_capA")
	wantCode(t, err, CodeInvalid)
	_, err = s.Verify(ctx, "", "run_capA")
	wantCode(t, err, CodeInvalid)

	late := *s
	late.Now = func() time.Time { return time.Now().Add(TTL + time.Minute) }
	_, err = late.Verify(ctx, tok, "run_capA")
	wantCode(t, err, CodeInvalid)
}

func TestVerifyBudget(t *testing.T) {
	s := newService(t)
	ctx := context.Background()
	tok, _ := mint(t, s, "run_capBudget", 40)
	for i := 1; i <= 40; i++ {
		if _, err := s.Verify(ctx, tok, "run_capBudget"); err != nil {
			t.Fatalf("call %d: %v", i, err)
		}
	}
	_, err := s.Verify(ctx, tok, "run_capBudget")
	wantCode(t, err, CodeBudgetExceeded)
}

func TestVerifyRevokedImmediately(t *testing.T) {
	s := newService(t)
	ctx := context.Background()
	tok, c := mint(t, s, "run_capRev", 5)
	if _, err := s.Verify(ctx, tok, "run_capRev"); err != nil {
		t.Fatal(err)
	}
	if err := s.Revoke(ctx, []Revoked{{JTI: c.ID, ExpiresAt: c.ExpiresAt.Time}}); err != nil {
		t.Fatal(err)
	}
	_, err := s.Verify(ctx, tok, "run_capRev")
	wantCode(t, err, CodeRevoked)
}

func TestVerifyRedisDown(t *testing.T) {
	s := newService(t)
	tok, _ := mint(t, s, "run_capDown", 5)
	s.Redis = redis.NewClient(&redis.Options{Addr: "127.0.0.1:1", MaxRetries: -1, DialTimeout: 200 * time.Millisecond})
	t.Cleanup(func() { _ = s.Redis.Close() })
	_, err := s.Verify(context.Background(), tok, "run_capDown")
	wantCode(t, err, CodeRevokedUnknown)
}

func TestVerifyRejectsForgedAlgorithmsAndKeys(t *testing.T) {
	s := newService(t)
	ctx := context.Background()
	claims := Claims{RunID: "run_forge", AgentID: "agent:x", UserID: "user:x", MaxToolCalls: 5,
		RegisteredClaims: jwt.RegisteredClaims{ID: "cap_forged", ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Minute))}}
	pub := s.Key.Public().(ed25519.PublicKey)
	_, other, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	none, err := jwt.NewWithClaims(jwt.SigningMethodNone, claims).SignedString(jwt.UnsafeAllowNoneSignatureType)
	if err != nil {
		t.Fatal(err)
	}
	hs, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString([]byte(pub))
	if err != nil {
		t.Fatal(err)
	}
	wrongKey, err := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims).SignedString(other)
	if err != nil {
		t.Fatal(err)
	}
	for name, tok := range map[string]string{"alg none": none, "hs256 with public key": hs, "other ed25519 key": wrongKey} {
		if _, err := s.Verify(ctx, tok, "run_forge"); CodeOf(err) != CodeInvalid {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestVerifyAgentKillSwitchKey(t *testing.T) {
	s := newService(t)
	ctx := context.Background()
	tok, _ := mint(t, s, "run_capAgent", 5)
	if err := s.RevokeAgentKey(ctx, "agent:x"); err != nil {
		t.Fatal(err)
	}
	_, err := s.Verify(ctx, tok, "run_capAgent")
	wantCode(t, err, CodeRevoked)
}

func TestRevokedJTIKeyExpiresWithTheToken(t *testing.T) {
	s := newService(t)
	ctx := context.Background()
	_, c := mint(t, s, "run_capTTL", 5)
	short := c.ID + "-short"
	t.Cleanup(func() { s.Redis.Del(context.Background(), RevokedJTIPrefix+short) })
	if err := s.Revoke(ctx, []Revoked{
		{JTI: c.ID, ExpiresAt: c.ExpiresAt.Time},
		{JTI: short, ExpiresAt: time.Now().Add(-time.Hour)}, // already expired: still a few seconds
	}); err != nil {
		t.Fatal(err)
	}
	ttl := s.Redis.TTL(ctx, RevokedJTIPrefix+c.ID).Val()
	if ttl < TTL-time.Minute || ttl > TTL+minRevokedTTL {
		t.Fatalf("ttl %s, want about the token lifetime %s", ttl, TTL)
	}
	if ttl := s.Redis.TTL(ctx, RevokedJTIPrefix+short).Val(); ttl <= 0 || ttl > minRevokedTTL {
		t.Fatalf("expired token ttl %s, want 0 < ttl <= %s", ttl, minRevokedTTL)
	}
}
