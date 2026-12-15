// Package governance implements field-level data governance (spec 7.1, M2 Task 8): output field
// paths, forbidden-field removal and tag redaction. It is pure: no I/O, no logging of content.
package governance

import (
	"fmt"
	"regexp"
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
	Path   string // concrete path, e.g. "[0].salary"
	Parent map[string]any
	Key    string
}

// Find returns every object member of root that matches p.
func Find(root any, p Path) []Hit {
	var hits []Hit
	var walk func(v any, i int, at string)
	walk = func(v any, i int, at string) {
		seg := p[i]
		last := i == len(p)-1
		switch t := v.(type) {
		case map[string]any:
			if seg.Any {
				return
			}
			child, ok := t[seg.Key]
			if !ok {
				return
			}
			next := join(at, seg.Key)
			if last {
				hits = append(hits, Hit{Path: next, Parent: t, Key: seg.Key})
				return
			}
			walk(child, i+1, next)
		case []any:
			if !seg.Any {
				return
			}
			for n, e := range t {
				walk(e, i+1, fmt.Sprintf("%s[%d]", at, n))
			}
		}
	}
	walk(root, 0, "")
	return hits
}

func join(at, key string) string {
	if at == "" {
		return key
	}
	if strings.HasSuffix(at, "]") {
		return at + "." + key
	}
	return at + "." + key
}
