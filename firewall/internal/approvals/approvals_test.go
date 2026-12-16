package approvals

import (
	"bytes"
	"testing"
)

func TestArgsDigestIsCanonicalAndSensitive(t *testing.T) {
	a, err := ArgsDigest([]byte(`{"to":{"ref":"v_1"},"amount":{"literal":10.0}}`))
	if err != nil {
		t.Fatal(err)
	}
	b, err := ArgsDigest([]byte(`{ "amount": {"literal": 10}, "to": {"ref": "v_1"} }`))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a, b) {
		t.Fatal("key order and number formatting must not change the digest")
	}
	c, err := ArgsDigest([]byte(`{"to":{"ref":"v_2"},"amount":{"literal":10}}`))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(a, c) {
		t.Fatal("a different ref must change the digest")
	}
	if _, err := ArgsDigest([]byte(`{`)); err == nil {
		t.Fatal("invalid JSON must fail")
	}
	if bytesEq(nil, nil) {
		t.Fatal("an empty digest never matches")
	}
}
