package values

import (
	"crypto/rand"
	"fmt"
	"strings"
	"time"
)

const crockford = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

// newULID returns a 26-character ULID (48-bit ms timestamp + 80 random bits, Crockford base32).
func newULID(now time.Time) (string, error) {
	var b [16]byte
	ms := uint64(now.UnixMilli()) //nolint:gosec // G115: UnixMilli is positive for any realistic clock
	for i := 5; i >= 0; i-- {
		b[i] = byte(ms)
		ms >>= 8
	}
	if _, err := rand.Read(b[6:]); err != nil {
		return "", fmt.Errorf("values: ulid entropy: %w", err)
	}
	// 128 bits -> 26 base32 chars (first char carries 3 bits).
	var out [26]byte
	var acc uint
	var bits int
	idx := 25
	for i := 15; i >= 0; i-- {
		acc |= uint(b[i]) << bits
		bits += 8
		for bits >= 5 && idx >= 1 {
			out[idx] = crockford[acc&31]
			acc >>= 5
			bits -= 5
			idx--
		}
	}
	out[0] = crockford[acc&31]
	return string(out[:]), nil
}

// ValidID reports whether id has the shape of a value id (v_ + 26 Crockford base32 chars). Callers
// validate ids from outside before they reach SQL, logs or JSON columns.
func ValidID(id string) bool {
	if len(id) != 28 || id[:2] != "v_" {
		return false
	}
	for i := 2; i < len(id); i++ {
		if !strings.ContainsRune(crockford, rune(id[i])) {
			return false
		}
	}
	return true
}
