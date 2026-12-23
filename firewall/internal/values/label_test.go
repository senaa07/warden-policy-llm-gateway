package values

import (
	"reflect"
	"slices"
	"testing"
)

// Join is the label lattice: untrusted wins, confidentiality is the max, reader clauses add up, tags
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
		{"intersection", []Label{L(Trusted, ConfInternal, "a", "b", "c"), L(Trusted, ConfInternal, "b", "c", "d")}, Label{Trusted, ConfInternal, []string{"&a|b|c", "&b|c|d"}, false, []string{}}},
		{"different users are both required, so nobody", []Label{L(Trusted, ConfInternal, "a"), L(Trusted, ConfInternal, "b")}, Label{Trusted, ConfInternal, []string{"&a", "&b"}, false, []string{}}},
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

// Reader lists are an AND of OR-lists: group ids survive a join, a person must match every clause,
// the join is associative, idempotent and order independent, and anything malformed is nobody.
func TestReaderClauses(t *testing.T) {
	join := func(rs ...[]string) []string {
		ls := make([]Label, len(rs))
		for i, r := range rs {
			ls[i] = Label{Integrity: Trusted, Confidentiality: ConfInternal, Readers: r}
		}
		return Join(ls...).Readers
	}
	fin, hr, pub := []string{"priya", "group:finance"}, []string{"group:hr"}, []string{Public}
	both := []string{"&group:finance|priya", "&group:hr"}
	for _, c := range []struct {
		name      string
		got, want []string
	}{
		{"one clause is a plain list", join(fin), []string{"group:finance", "priya"}},
		{"two groups", join(fin, hr), both},
		{"order independent", join(hr, fin), both},
		{"idempotent", join(join(fin, hr), join(fin, hr), hr), both},
		{"associative", join(join(fin, hr), []string{"group:eng"}), join(fin, join(hr, []string{"group:eng"}))},
		{"public adds nothing", join(pub, hr, pub), hr},
		{"public only", join(pub, pub), pub},
		{"a superset clause is absorbed", join(fin, []string{"priya"}), []string{"priya"}},
		{"absorbed inside an encoded list", join(both, []string{"group:hr", "sam"}, []string{"group:finance"}), []string{"&group:finance", "&group:hr"}},
		{"nobody absorbs", join(both, []string{}), []string{}},
		{"nil is nobody", join(nil, pub), []string{}},
		{"empty encoded clause", join([]string{"&group:hr", "&"}), []string{}},
		{"mixed encoded and plain", join([]string{"&group:hr", "priya"}), []string{}},
		{"mixed with public", join([]string{"&group:hr", Public}), []string{}},
		{"public inside a clause", join([]string{"&public|priya"}), []string{}},
		{"separator in an id", join([]string{"a|b"}, pub), []string{}},
		{"marker in a clause id", join([]string{"&&priya"}), []string{}},
		{"empty id", join([]string{""}), []string{}},
	} {
		if !slices.Equal(c.got, c.want) {
			t.Errorf("%s: %v, want %v", c.name, c.got, c.want)
		}
	}
	for _, c := range []struct {
		readers, tokens []string
		want            bool
	}{
		{both, []string{"sam", "group:finance", "group:hr"}, true},
		{both, []string{"priya", "group:hr"}, true},
		{both, []string{"sam", "group:finance"}, false},
		{both, []string{"sam", "group:hr"}, false},
		{both, []string{"&group:hr"}, false},
		{fin, []string{"priya"}, true},
		{pub, []string{"anyone"}, true},
		{pub, nil, false},
		{[]string{}, []string{"priya"}, false},
		{[]string{"&group:hr", "priya"}, []string{"priya", "group:hr"}, false},
	} {
		if got := Covers(c.readers, c.tokens); got != c.want {
			t.Errorf("Covers(%v, %v) = %v", c.readers, c.tokens, got)
		}
	}
}
