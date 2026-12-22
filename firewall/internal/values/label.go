// Package values stores labeled, encrypted values and their lineage (spec 7.1, FR-03).
package values

import (
	"fmt"
	"maps"
	"slices"
	"strings"
)

// Integrity levels, lowest first.
const (
	Untrusted = "untrusted"
	Trusted   = "trusted"
)

// Confidentiality levels, lowest first.
const (
	ConfPublic       = "public"
	ConfInternal     = "internal"
	ConfConfidential = "confidential"
	ConfRestricted   = "restricted"
)

// Public in Readers means everyone: it is the universal set under intersection.
const Public = "public"

// Label is the security label of a value. Extend with new fields by updating Join and Valid;
// nothing else depends on the field list.
type Label struct {
	Integrity       string   `json:"integrity"`
	Confidentiality string   `json:"confidentiality"`
	Readers         []string `json:"readers"`
	Endorsed        bool     `json:"endorsed"`
	// Tags are data tags (pii, financial, ...). They only accumulate: a join is the union.
	Tags []string `json:"tags"`
}

func integrityRank(s string) (int, bool) {
	switch s {
	case Untrusted:
		return 0, true
	case Trusted:
		return 1, true
	}
	return 0, false
}

func confRank(s string) (int, bool) {
	switch s {
	case ConfPublic:
		return 0, true
	case ConfInternal:
		return 1, true
	case ConfConfidential:
		return 2, true
	case ConfRestricted:
		return 3, true
	}
	return 0, false
}

// Valid reports whether the label uses known levels.
func (l Label) Valid() error {
	if _, ok := integrityRank(l.Integrity); !ok {
		return fmt.Errorf("values: unknown integrity %q", l.Integrity)
	}
	if _, ok := confRank(l.Confidentiality); !ok {
		return fmt.Errorf("values: unknown confidentiality %q", l.Confidentiality)
	}
	for _, t := range l.Tags {
		if !ValidTag(t) {
			return fmt.Errorf("values: invalid tag %q", t)
		}
	}
	return nil
}

// ValidTag reports whether t is a usable tag name: it appears inside a "<tag/>" placeholder and in
// reason codes, so it is limited to lowercase letters, digits, "_" and "-".
func ValidTag(t string) bool {
	if t == "" || len(t) > 64 {
		return false
	}
	for _, r := range t {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '_' && r != '-' {
			return false
		}
	}
	return true
}

// A reader list is an AND of OR-lists ("clauses"): a person may read when every clause names them or
// one of their groups. One clause is stored as the plain id list ([] is nobody, ["public"] is
// everyone); two or more are stored as one entry per clause, "&" and the ids joined with "|".
// Groups stay group ids: they are never expanded to users, membership is checked at each read.

// Clauses decodes a reader list. No clause means everyone; an empty clause means nobody, which is
// also what a malformed list decodes to.
func Clauses(readers []string) [][]string {
	nobody := [][]string{{}}
	clause := func(ids []string) []string { return slices.Compact(slices.Sorted(slices.Values(ids))) }
	bad := func(id string) bool { return id == "" || strings.HasPrefix(id, "&") || strings.Contains(id, "|") }
	if !slices.ContainsFunc(readers, func(r string) bool { return strings.HasPrefix(r, "&") }) {
		switch {
		case slices.ContainsFunc(readers, bad):
			return nobody
		case slices.Contains(readers, Public):
			return nil
		}
		return [][]string{clause(readers)}
	}
	out := make([][]string, 0, len(readers))
	for _, r := range readers {
		body, encoded := strings.CutPrefix(r, "&")
		ids := strings.Split(body, "|")
		if !encoded || slices.Contains(ids, Public) || slices.ContainsFunc(ids, bad) {
			return nobody
		}
		out = append(out, clause(ids))
	}
	return out
}

// Covers reports whether a person with these tokens (their id and the ids of their enabled groups)
// is a reader: every clause names one of them. No tokens is nobody, also for public readers.
func Covers(readers, tokens []string) bool {
	if len(tokens) == 0 {
		return false
	}
	for _, c := range Clauses(readers) {
		if !slices.ContainsFunc(c, func(id string) bool { return slices.Contains(tokens, id) }) {
			return false
		}
	}
	return true
}

// joinReaders encodes the AND of all clauses. A clause that contains another one adds nothing and is
// dropped, so an empty clause (nobody) absorbs everything.
func joinReaders(all [][]string) []string {
	slices.SortFunc(all, slices.Compare[[]string])
	all = slices.CompactFunc(all, slices.Equal[[]string])
	keep := [][]string{}
	for i, c := range all {
		implied := false
		for j, d := range all {
			if i != j && !slices.ContainsFunc(d, func(id string) bool { return !slices.Contains(c, id) }) {
				implied = true
				break
			}
		}
		if !implied {
			keep = append(keep, c)
		}
	}
	switch len(keep) {
	case 0:
		return []string{Public}
	case 1:
		return append([]string{}, keep[0]...)
	}
	out := make([]string, len(keep))
	for i, c := range keep {
		out[i] = "&" + strings.Join(c, "|")
	}
	return out
}

// Join combines labels: minimum integrity, maximum confidentiality, intersection of readers (the
// AND of every input's clauses; public adds none). Endorsed is conservative: the result is endorsed
// only if every input is, so deriving or mixing never creates an endorsement. An unknown level is
// treated as the most restrictive (untrusted / restricted), so a corrupt label can never relax a
// join. Tags are the union of all input tags. Join() with no labels is the identity: trusted,
// public, readable by everyone.
func Join(ls ...Label) Label {
	out := Label{Integrity: Trusted, Confidentiality: ConfPublic, Endorsed: len(ls) > 0}
	var clauses [][]string
	tagSet := map[string]struct{}{}
	for _, l := range ls {
		for _, t := range l.Tags {
			tagSet[t] = struct{}{}
		}
		if r, ok := integrityRank(l.Integrity); !ok || r == 0 {
			out.Integrity = Untrusted
		}
		cr, ok := confRank(l.Confidentiality)
		if !ok {
			cr = 3
		}
		if oc, _ := confRank(out.Confidentiality); cr > oc {
			out.Confidentiality = []string{ConfPublic, ConfInternal, ConfConfidential, ConfRestricted}[cr]
		}
		if !l.Endorsed {
			out.Endorsed = false
		}
		clauses = append(clauses, Clauses(l.Readers)...)
	}
	out.Tags = slices.Sorted(maps.Keys(tagSet))
	if out.Tags == nil {
		out.Tags = []string{}
	}
	out.Readers = joinReaders(clauses)
	return out
}

// WithinCap reports whether confidentiality level is at or below limit. An unknown level (on either
// side) is never within the cap.
func WithinCap(level, limit string) bool {
	l, ok1 := confRank(level)
	c, ok2 := confRank(limit)
	return ok1 && ok2 && l <= c
}

// KnownConfidentiality reports whether s is one of the four confidentiality levels.
func KnownConfidentiality(s string) bool {
	_, ok := confRank(s)
	return ok
}
