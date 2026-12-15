package values

import (
	"reflect"
	"testing"
)

func TestJoin(t *testing.T) {
	L := func(i, c string, r ...string) Label { return Label{Integrity: i, Confidentiality: c, Readers: r} }
	tests := []struct {
		name string
		in   []Label
		want Label
	}{
		{"identity", nil, Label{Trusted, ConfPublic, []string{Public}, false, []string{}}},
		{"untrusted wins", []Label{L(Trusted, ConfPublic, Public), L(Untrusted, ConfPublic, Public)}, Label{Untrusted, ConfPublic, []string{Public}, false, []string{}}},
		{"max confidentiality", []Label{L(Trusted, ConfInternal, Public), L(Trusted, ConfRestricted, Public), L(Trusted, ConfConfidential, Public)}, Label{Trusted, ConfRestricted, []string{Public}, false, []string{}}},
		{"public is universal", []Label{L(Trusted, ConfInternal, Public), L(Trusted, ConfInternal, "bob", "alice")}, Label{Trusted, ConfInternal, []string{"alice", "bob"}, false, []string{}}},
		{"intersection", []Label{L(Trusted, ConfInternal, "a", "b", "c"), L(Trusted, ConfInternal, "b", "c", "d")}, Label{Trusted, ConfInternal, []string{"b", "c"}, false, []string{}}},
		{"disjoint is nobody", []Label{L(Trusted, ConfInternal, "a"), L(Trusted, ConfInternal, "b")}, Label{Trusted, ConfInternal, []string{}, false, []string{}}},
		{"untrusted confidential + trusted public", []Label{L(Untrusted, ConfConfidential, "alice", "bob"), L(Trusted, ConfPublic, Public)}, Label{Untrusted, ConfConfidential, []string{"alice", "bob"}, false, []string{}}},
		{"unknown level fails closed", []Label{L("bogus", "bogus", Public)}, Label{Untrusted, ConfRestricted, []string{Public}, false, []string{}}},
		{"endorsed only if all", []Label{{Untrusted, ConfPublic, []string{Public}, true, nil}, {Untrusted, ConfPublic, []string{Public}, true, nil}}, Label{Untrusted, ConfPublic, []string{Public}, true, []string{}}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := Join(tc.in...); !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got %+v want %+v", got, tc.want)
			}
		})
	}
}

func TestJoinUnionsTags(t *testing.T) {
	a := Label{Integrity: Trusted, Confidentiality: ConfInternal, Readers: []string{Public}, Tags: []string{"pii", "hr"}}
	b := Label{Integrity: Trusted, Confidentiality: ConfInternal, Readers: []string{Public}, Tags: []string{"hr", "financial"}}
	got := Join(a, b).Tags
	if !reflect.DeepEqual(got, []string{"financial", "hr", "pii"}) {
		t.Fatalf("tags = %v", got)
	}
	if Join(a, Label{Integrity: "bogus", Confidentiality: "bogus"}).Confidentiality != ConfRestricted {
		t.Fatal("unknown level must stay restricted")
	}
	if err := (Label{Integrity: Trusted, Confidentiality: ConfPublic, Tags: []string{"Bad Tag"}}).Valid(); err == nil {
		t.Fatal("invalid tag accepted")
	}
}

func TestJoinDoesNotAliasInput(t *testing.T) {
	a := Label{Trusted, ConfPublic, []string{"b", "a"}, false, []string{}}
	Join(a, Label{Trusted, ConfPublic, []string{"a", "b"}, false, []string{}})
	if a.Readers[0] != "b" {
		t.Fatal("Join mutated its input")
	}
}
