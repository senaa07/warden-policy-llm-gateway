package values

import (
	"reflect"
	"testing"
	"time"
)

func TestJoin(t *testing.T) {
	L := func(i, c string, r ...string) Label { return Label{Integrity: i, Confidentiality: c, Readers: r} }
	tests := []struct {
		name string
		in   []Label
		want Label
	}{
		{"identity", nil, Label{Trusted, ConfPublic, []string{Public}, false}},
		{"untrusted wins", []Label{L(Trusted, ConfPublic, Public), L(Untrusted, ConfPublic, Public)}, Label{Untrusted, ConfPublic, []string{Public}, false}},
		{"max confidentiality", []Label{L(Trusted, ConfInternal, Public), L(Trusted, ConfRestricted, Public), L(Trusted, ConfConfidential, Public)}, Label{Trusted, ConfRestricted, []string{Public}, false}},
		{"public is universal", []Label{L(Trusted, ConfInternal, Public), L(Trusted, ConfInternal, "bob", "alice")}, Label{Trusted, ConfInternal, []string{"alice", "bob"}, false}},
		{"intersection", []Label{L(Trusted, ConfInternal, "a", "b", "c"), L(Trusted, ConfInternal, "b", "c", "d")}, Label{Trusted, ConfInternal, []string{"b", "c"}, false}},
		{"disjoint is nobody", []Label{L(Trusted, ConfInternal, "a"), L(Trusted, ConfInternal, "b")}, Label{Trusted, ConfInternal, []string{}, false}},
		{"untrusted confidential + trusted public", []Label{L(Untrusted, ConfConfidential, "alice", "bob"), L(Trusted, ConfPublic, Public)}, Label{Untrusted, ConfConfidential, []string{"alice", "bob"}, false}},
		{"unknown level fails closed", []Label{L("bogus", "bogus", Public)}, Label{Untrusted, ConfRestricted, []string{Public}, false}},
		{"endorsed only if all", []Label{{Untrusted, ConfPublic, []string{Public}, true}, {Untrusted, ConfPublic, []string{Public}, true}}, Label{Untrusted, ConfPublic, []string{Public}, true}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := Join(tc.in...); !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got %+v want %+v", got, tc.want)
			}
		})
	}
}

func TestJoinDoesNotAliasInput(t *testing.T) {
	a := Label{Trusted, ConfPublic, []string{"b", "a"}, false}
	Join(a, Label{Trusted, ConfPublic, []string{"a", "b"}, false})
	if a.Readers[0] != "b" {
		t.Fatal("Join mutated its input")
	}
}

func TestULID(t *testing.T) {
	a, err := newULID(time.UnixMilli(1_700_000_000_000))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := newULID(time.UnixMilli(1_700_000_000_001))
	if len(a) != 26 || a == b || a[:10] >= b[:10] && a[:10] != b[:10] {
		t.Fatalf("bad ulids %s %s", a, b)
	}
	if a > "7ZZZZZZZZZZZZZZZZZZZZZZZZZ" {
		t.Fatal("overflow first char")
	}
}
