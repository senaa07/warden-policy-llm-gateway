package broker

import (
	"crypto/ed25519"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func key(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	k, err := ParseKey("IS+z2m2M7xhJFdhVPF9GIylSjCqjm11D0da4WWgcFdw=")
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// Mint issues a short-lived credential with exactly five claims and refuses empty input or a bad key.
func TestMint(t *testing.T) {
	t.Run("claims, expiry and unique jti", func(t *testing.T) {
		k := key(t)
		now := time.Unix(1_800_000_000, 0)
		b := &Broker{Key: k, Now: func() time.Time { return now }}
		tok, err := b.Mint("priya@acme.test", "mail.send_email", "tc-1")
		if err != nil {
			t.Fatal(err)
		}
		var c jwt.MapClaims
		if _, err := jwt.ParseWithClaims(tok, &c, func(*jwt.Token) (any, error) { return k.Public(), nil },
			jwt.WithValidMethods([]string{"EdDSA"}), jwt.WithTimeFunc(func() time.Time { return now })); err != nil {
			t.Fatal(err)
		}
		if c["sub"] != "priya@acme.test" || c["scope"] != "mail.send_email" || c["call"] != "tc-1" {
			t.Fatalf("claims %v", c)
		}
		if exp, _ := c["exp"].(float64); int64(exp) != now.Add(60*time.Second).Unix() {
			t.Fatalf("exp %v", c["exp"])
		}
		if j, _ := c["jti"].(string); len(j) != 32 {
			t.Fatalf("jti %v", c["jti"])
		}
		if len(c) != 5 {
			t.Fatalf("unexpected claims %v", c)
		}
		tok2, _ := b.Mint("priya@acme.test", "mail.send_email", "tc-1")
		var c2 jwt.MapClaims
		_, _ = jwt.ParseWithClaims(tok2, &c2, func(*jwt.Token) (any, error) { return k.Public(), nil })
		if c2["jti"] == c["jti"] {
			t.Fatal("jti repeated")
		}
		// Expired after 60 s.
		if _, err := jwt.ParseWithClaims(tok, &jwt.MapClaims{}, func(*jwt.Token) (any, error) { return k.Public(), nil },
			jwt.WithTimeFunc(func() time.Time { return now.Add(61 * time.Second) })); err == nil {
			t.Fatal("credential still valid after 61 s")
		}
	})

	t.Run("empty and bad keys", func(t *testing.T) {
		b := &Broker{Key: key(t)}
		if _, err := b.Mint("", "mail", "tc"); err == nil {
			t.Fatal("empty user")
		}
		if _, err := b.Mint("a@b", "", "tc"); err == nil {
			t.Fatal("empty server")
		}
		if _, err := b.Mint("a@b", "mail", ""); err == nil {
			t.Fatal("empty call")
		}
		if _, err := (&Broker{}).Mint("a@b", "mail", "tc"); err == nil {
			t.Fatal("no key")
		}
		if _, err := ParseKey("not-base64!"); err == nil {
			t.Fatal("bad b64")
		}
		if _, err := ParseKey("AAAA"); err == nil {
			t.Fatal("short seed")
		}
	})
}
