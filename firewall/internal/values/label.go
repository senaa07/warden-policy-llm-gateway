// Package values stores labeled, encrypted values and their lineage (spec 7.1, FR-03).
package values

import (
	"fmt"
	"maps"
	"slices"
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

// Join combines labels: minimum integrity, maximum confidentiality, intersection of readers
// (public is the universal set). Endorsed is conservative: the result is endorsed only if every
// input is, so deriving or mixing never creates an endorsement. An unknown level is treated as
// the most restrictive (untrusted / restricted), so a corrupt label can never relax a join.
// Tags are the union of all input tags. Join() with no labels is the identity: trusted, public, readable by everyone.
func Join(ls ...Label) Label {
	out := Label{Integrity: Trusted, Confidentiality: ConfPublic, Endorsed: len(ls) > 0}
	universal := true
	var set []string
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
		if slices.Contains(l.Readers, Public) {
			continue
		}
		if universal {
			set = slices.Clone(l.Readers)
			universal = false
			continue
		}
		set = slices.DeleteFunc(set, func(r string) bool { return !slices.Contains(l.Readers, r) })
	}
	out.Tags = slices.Sorted(maps.Keys(tagSet))
	if out.Tags == nil {
		out.Tags = []string{}
	}
	if universal {
		out.Readers = []string{Public}
		return out
	}
	slices.Sort(set)
	out.Readers = slices.Compact(set)
	if out.Readers == nil {
		out.Readers = []string{}
	}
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
