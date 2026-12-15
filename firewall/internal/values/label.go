// Package values stores labeled, encrypted values and their lineage (spec 7.1, FR-03).
package values

import (
	"fmt"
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

// Label is the security label of a value. Extend with new fields (e.g. Tags, joined by union)
// by updating Join and Valid; nothing else depends on the field list.
type Label struct {
	Integrity       string   `json:"integrity"`
	Confidentiality string   `json:"confidentiality"`
	Readers         []string `json:"readers"`
	Endorsed        bool     `json:"endorsed"`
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
	return nil
}

// Join combines labels: minimum integrity, maximum confidentiality, intersection of readers
// (public is the universal set). Endorsed is conservative: the result is endorsed only if every
// input is, so deriving or mixing never creates an endorsement. An unknown level is treated as
// the most restrictive (untrusted / restricted), so a corrupt label can never relax a join.
// Join() with no labels is the identity: trusted, public, readable by everyone.
func Join(ls ...Label) Label {
	out := Label{Integrity: Trusted, Confidentiality: ConfPublic, Endorsed: len(ls) > 0}
	universal := true
	var set []string
	for _, l := range ls {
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
