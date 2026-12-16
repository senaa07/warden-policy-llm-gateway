package values

import (
	"testing"
	"time"
)

func TestULID(t *testing.T) {
	a, err := newULID(time.UnixMilli(1_700_000_000_000))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := newULID(time.UnixMilli(1_700_000_000_001))
	if len(a) != 26 || a == b || a[:10] > b[:10] {
		t.Fatalf("bad ulids %s %s", a, b)
	}
	if a > "7ZZZZZZZZZZZZZZZZZZZZZZZZZ" {
		t.Fatal("overflow first char")
	}
}
