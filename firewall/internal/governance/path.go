// Package governance implements field-level data governance (spec 7.1, M2 Task 8): output field
// paths, forbidden-field removal and tag redaction. It is pure: no I/O, no logging of content.
package governance

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// Path is a parsed field path: a dotted sequence of object keys and "[*]" (every array element),
// e.g. "salary", "[*].salary", "person.ids[*].number" written as "person.ids.[*].number".
type Path []Segment

// Segment is one path step: an object key, or every element of an array.
type Segment struct {
	Key string
	Any bool
}

var keyRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_-]*$`)

// ParsePath parses a path. The empty path and unknown syntax are errors.
func ParsePath(s string) (Path, error) {
	if s == "" {
		return nil, fmt.Errorf("field path is empty")
	}
	var p Path
	for _, part := range strings.Split(s, ".") {
		switch {
		case part == "[*]":
			p = append(p, Segment{Any: true})
		case keyRe.MatchString(part):
			p = append(p, Segment{Key: part})
		default:
			return nil, fmt.Errorf("bad field path %q: segment %q is neither a key nor [*]", s, part)
		}
	}
	if p[len(p)-1].Any {
		return nil, fmt.Errorf("bad field path %q: it must end in a key", s)
	}
	return p, nil
}

// Name is the placeholder name of the path: its last key.
func (p Path) Name() string { return p[len(p)-1].Key }

// Hit is one concrete occurrence of a path inside a document.
type Hit struct {
	Path   string // concrete path using the document's own key spelling, e.g. "[0].salary"
	Parent map[string]any
	Key    string
}

// Find returns every object member of root that matches p and the places where the document does
// not have the shape the path declares (fail closed: the caller treats any mismatch as a reason to
// label the whole output conservatively). Keys match case-insensitively. A mismatch is an object
// where an array was declared (or the reverse), a scalar in the middle of the path, or a key that
// is absent.
func Find(root any, p Path) (hits []Hit, mismatches []string) {
	var walk func(v any, i int, at string)
	walk = func(v any, i int, at string) {
		seg := p[i]
		last := i == len(p)-1
		where := at
		if where == "" {
			where = "$"
		}
		switch t := v.(type) {
		case map[string]any:
			if seg.Any {
				mismatches = append(mismatches, where+": expected an array, found an object")
				return
			}
			found := false
			for _, k := range sortedKeys(t) {
				if !strings.EqualFold(k, seg.Key) {
					continue
				}
				found = true
				next := join(at, k)
				if last {
					hits = append(hits, Hit{Path: next, Parent: t, Key: k})
				} else {
					walk(t[k], i+1, next)
				}
			}
			if !found {
				mismatches = append(mismatches, join(at, seg.Key)+": missing")
			}
		case []any:
			if !seg.Any {
				mismatches = append(mismatches, where+": expected an object, found an array")
				return
			}
			for n, e := range t {
				walk(e, i+1, fmt.Sprintf("%s[%d]", at, n))
			}
		default:
			mismatches = append(mismatches, where+": expected "+map[bool]string{true: "an array", false: "an object"}[seg.Any]+", found a scalar")
		}
	}
	walk(root, 0, "")
	return hits, mismatches
}

func sortedKeys(m map[string]any) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	slices.Sort(ks)
	return ks
}

func join(at, key string) string {
	if at == "" {
		return key
	}
	return at + "." + key
}
