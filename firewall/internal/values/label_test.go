package values

import (
	"reflect"
	"slices"
	"testing"
)

// Join is the label lattice: untrusted wins, confidentiality is the max, readers intersect, tags
// union, unknown levels fail closed, and no input is mutated.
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
		{"tags are unioned", []Label{{Trusted, ConfInternal, []string{Public}, false, []string{"pii", "hr"}}, {Trusted, ConfInternal, []string{Public}, false, []string{"hr", "financial"}}}, Label{Trusted, ConfInternal, []string{Public}, false, []string{"financial", "hr", "pii"}}},
		{"endorsed only if all", []Label{{Untrusted, ConfPublic, []string{Public}, true, nil}, {Untrusted, ConfPublic, []string{Public}, true, nil}}, Label{Untrusted, ConfPublic, []string{Public}, true, []string{}}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var orig []Label
			for _, l := range tc.in {
				orig = append(orig, Label{l.Integrity, l.Confidentiality, slices.Clone(l.Readers), l.Endorsed, slices.Clone(l.Tags)})
			}
			if got := Join(tc.in...); !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got %+v want %+v", got, tc.want)
			}
			if !reflect.DeepEqual(tc.in, orig) {
				t.Fatalf("Join mutated its input: %+v -> %+v", orig, tc.in)
			}
		})
	}
}

func TestLabelValidRejectsBadTag(t *testing.T) {
	if err := (Label{Integrity: Trusted, Confidentiality: ConfPublic, Tags: []string{"Bad Tag"}}).Valid(); err == nil {
		t.Fatal("invalid tag accepted")
	}
}
