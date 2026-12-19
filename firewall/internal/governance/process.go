package governance

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
)

// MaxChildren bounds how many labelled child values one output may produce.
const MaxChildren = 256

// maxReasons bounds the FIELD_FORBIDDEN reasons one audit row lists; the rest are counted.
const maxReasons = 50

// Field is the governance of one output path.
type Field struct {
	Path      string
	Forbidden bool
	Key       any // opaque to this package: the caller's label spec for the field
}

// Child is a labelled field extracted from the output: its concrete path and JSON content.
type Child struct {
	Path    string // concrete, e.g. "[0].salary"
	Field   string // the annotation path it matched, e.g. "[*].salary"
	Content []byte // JSON encoding of the field's value
	Key     any    // the matching Field.Key
}

// Result is a processed output.
type Result struct {
	// Content is the output with forbidden fields replaced by "<name/>". For a non-JSON output of a
	// tool that has forbidden fields it is Withheld (the raw text is never kept).
	Content []byte
	// Forbidden lists the concrete paths that were replaced (capped; see ForbiddenMore).
	Forbidden     []string
	ForbiddenMore int
	// Children are the labelled (non-forbidden) fields present, taken from the output.
	Children []Child
	// Mismatch lists where the output did not have the declared shape. When set, the caller must
	// label the whole output with the maximum of every governed field's label and tags, and every
	// key named like a forbidden field has been replaced at any depth.
	Mismatch []string
	// NotJSON is set for output that is not a JSON document.
	NotJSON bool
}

// Withheld replaces non-JSON output of a tool whose raw text may carry a forbidden field.
const Withheld = "<output_withheld/>"

// Placeholder is the text that replaces removed data: "<name/>".
func Placeholder(name string) string { return "<" + name + "/>" }

// Marshal encodes v as JSON without HTML escaping, so a stored placeholder reads <name/>.
func Marshal(v any) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(b.Bytes(), "\n"), nil
}

// Process removes forbidden fields from an output and collects the labelled fields. It fails
// closed: a shape that differs from the annotation, or output that is not JSON, never returns raw
// content of a tool with forbidden fields. Errors never echo content.
func Process(content []byte, fields []Field) (Result, error) {
	if len(fields) == 0 {
		return Result{Content: content}, nil
	}
	hasForbidden := slices.ContainsFunc(fields, func(f Field) bool { return f.Forbidden })
	var root any
	dec := json.NewDecoder(bytes.NewReader(content))
	dec.UseNumber()
	err := dec.Decode(&root)
	if err == nil {
		if _, terr := dec.Token(); terr != io.EOF {
			err = errors.New("trailing data")
		}
	}
	if err == nil && hasForbidden {
		switch root.(type) {
		case map[string]any, []any:
		default:
			err = errors.New("not an object or array") // a quoted string or scalar is as opaque as text
		}
	}
	if err != nil {
		res := Result{NotJSON: true, Mismatch: []string{"$: output is not a JSON document"}, Content: content}
		if hasForbidden {
			res.Content = []byte(Withheld)
		}
		return res, nil
	}
	parsed := make([]Path, len(fields))
	for i, f := range fields {
		p, err := ParsePath(f.Path)
		if err != nil {
			return Result{}, err
		}
		parsed[i] = p
	}
	var res Result
	var forbidden []string
	mismatch := map[string]bool{}
	forbiddenNames := map[string]bool{}
	for i, f := range fields {
		hits, mm := Find(root, parsed[i])
		for _, m := range mm {
			mismatch[f.Path+" @ "+m] = true
		}
		if !f.Forbidden {
			continue
		}
		forbiddenNames[strings.ToLower(parsed[i].Name())] = true
		for _, h := range hits {
			h.Parent[h.Key] = Placeholder(parsed[i].Name())
			forbidden = append(forbidden, h.Path)
		}
	}
	if len(mismatch) > 0 {
		res.Mismatch = slices.Sorted(maps(mismatch))
	}
	// Always replace every key named like a forbidden field, at any depth and in any case, not just
	// at the declared paths: a nested copy (a manager record, say) must not be stored raw either.
	scrub(root, forbiddenNames, "", &forbidden)
	if hasForbidden {
		// A string value that is itself a JSON document (a wrapper, an array of encoded records) is
		// opaque to the key scrub above: decode it, scrub it the same way and re-encode it in place.
		var eerr error
		if root, eerr = embedded(root, forbiddenNames, "", 0, &forbidden); eerr != nil {
			return Result{NotJSON: true, Mismatch: []string{"$: " + eerr.Error()}, Content: []byte(Withheld)}, nil
		}
	}
	slices.Sort(forbidden)
	forbidden = slices.Compact(forbidden)
	if len(forbidden) > maxReasons {
		res.ForbiddenMore = len(forbidden) - maxReasons
		forbidden = forbidden[:maxReasons]
	}
	res.Forbidden = forbidden
	for i, f := range fields {
		if f.Forbidden {
			continue
		}
		hits, _ := Find(root, parsed[i])
		for _, h := range hits {
			if s, ok := h.Parent[h.Key].(string); ok && isPlaceholder(s) {
				continue // a forbidden ancestor already replaced it
			}
			b, err := Marshal(h.Parent[h.Key])
			if err != nil {
				return Result{}, fmt.Errorf("governance: field %s: %w", h.Path, err)
			}
			res.Children = append(res.Children, Child{Path: h.Path, Field: f.Path, Content: b, Key: f.Key})
			if len(res.Children) > MaxChildren {
				return Result{}, errors.New("governance: output has too many labelled fields")
			}
		}
	}
	slices.SortFunc(res.Children, func(a, b Child) int { return strings.Compare(a.Path, b.Path) })
	out, err := Marshal(root)
	if err != nil {
		return Result{}, fmt.Errorf("governance: re-encode: %w", err)
	}
	res.Content = out
	return res, nil
}

func isPlaceholder(s string) bool { return strings.HasPrefix(s, "<") && strings.HasSuffix(s, "/>") }

func maps(m map[string]bool) func(yield func(string) bool) {
	return func(yield func(string) bool) {
		for k := range m {
			if !yield(k) {
				return
			}
		}
	}
}

// scrub replaces, at any depth, the value of every object key whose lowercased name is in names.
func scrub(v any, names map[string]bool, at string, done *[]string) {
	switch t := v.(type) {
	case map[string]any:
		for _, k := range sortedKeys(t) {
			next := join(at, k)
			if names[strings.ToLower(k)] {
				if s, ok := t[k].(string); !ok || s != Placeholder(k) {
					t[k] = Placeholder(k)
					*done = append(*done, next)
				}
				continue
			}
			scrub(t[k], names, next, done)
		}
	case []any:
		for i, e := range t {
			scrub(e, names, fmt.Sprintf("%s[%d]", at, i), done)
		}
	}
}

// maxEmbedDepth bounds how many times a JSON document may be encoded inside a string.
const maxEmbedDepth = 4

var (
	errTooDeep       = errors.New("JSON strings nested too deeply")
	errNotStrictJSON = errors.New("string is not one strict JSON document and names a forbidden field")
)

// mentions reports whether s contains any forbidden field name, ignoring case.
func mentions(s string, names map[string]bool) bool {
	l := strings.ToLower(s)
	for n := range names {
		if strings.Contains(l, n) {
			return true
		}
	}
	return false
}

// embedded returns v with every string that decodes as a JSON object, array or string replaced by
// its scrubbed, re-encoded form (recursively, up to maxEmbedDepth). Too deep a nest fails closed.
func embedded(v any, names map[string]bool, at string, depth int, done *[]string) (any, error) {
	switch t := v.(type) {
	case map[string]any:
		for _, k := range sortedKeys(t) {
			n, err := embedded(t[k], names, join(at, k), depth, done)
			if err != nil {
				return nil, err
			}
			t[k] = n
		}
	case []any:
		for i := range t {
			n, err := embedded(t[i], names, fmt.Sprintf("%s[%d]", at, i), depth, done)
			if err != nil {
				return nil, err
			}
			t[i] = n
		}
	case string:
		if isPlaceholder(t) {
			return t, nil
		}
		trimmed := strings.TrimSpace(t)
		var inner any
		var trailing bool
		dec := json.NewDecoder(strings.NewReader(trimmed))
		dec.UseNumber()
		ok := trimmed != "" && strings.ContainsRune("{[\"", rune(trimmed[0])) && dec.Decode(&inner) == nil
		if ok {
			_, terr := dec.Token()
			trailing = terr != io.EOF
		}
		if !ok || trailing {
			// Text, or JSON that is not one strict document (NDJSON, a Python repr, a trailing comma, a
			// BOM, leading or trailing text): it cannot be scrubbed by key, so it fails closed if it
			// mentions a forbidden field, and trailing data after a valid document always does.
			if trailing || mentions(t, names) {
				return nil, errNotStrictJSON
			}
			return t, nil
		}
		if depth >= maxEmbedDepth {
			return nil, errTooDeep
		}
		before := len(*done)
		scrub(inner, names, at, done)
		inner, err := embedded(inner, names, at, depth+1, done)
		if err != nil {
			return nil, err
		}
		if len(*done) == before {
			return t, nil // nothing was removed: keep the tool's bytes
		}
		if s, ok := inner.(string); ok {
			return s, nil // a JSON string literal: its decoded text, already scrubbed if it held JSON
		}
		b, err := Marshal(inner)
		if err != nil {
			return nil, err
		}
		return string(b), nil
	}
	return v, nil
}
