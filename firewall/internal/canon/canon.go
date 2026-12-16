// Package canon produces RFC 8785 (JCS) canonical JSON and sha256 digests of it.
package canon

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"

	"github.com/gowebpki/jcs"
)

// JCS returns the RFC 8785 canonical form of v. v is first marshaled with
// encoding/json (so json.RawMessage, maps and structs all work), then
// re-serialized with sorted keys, ES6 number formatting and minimal string escapes.
func JCS(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("canon: marshal: %w", err)
	}
	out, err := jcs.Transform(raw)
	if err != nil {
		return nil, fmt.Errorf("canon: jcs: %w", err)
	}
	return out, nil
}

// SHA256 returns the sha256 digest of b.
func SHA256(b []byte) []byte {
	h := sha256.Sum256(b)
	return h[:]
}
