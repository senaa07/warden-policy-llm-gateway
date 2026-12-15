package governance

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
)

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

// Result is a processed structured output.
type Result struct {
	// Content is the output with every forbidden field replaced by "<name/>".
	Content []byte
	// Forbidden lists the concrete paths that were replaced.
	Forbidden []string
	// Children are the labelled (non-forbidden) fields present, taken from the output.
	Children []Child
}

// Placeholder is the text that replaces removed data: "<name/>".
func Placeholder(name string) string { return "<" + name + "/>" }

// Process removes forbidden fields from a JSON output and collects the labelled fields. Content
// that is not a JSON document is an error whenever fields are declared (it cannot be sanitised),
// and error text never carries content.
func Process(content []byte, fields []Field) (Result, error) {
	if len(fields) == 0 {
		return Result{Content: content}, nil
	}
	dec := json.NewDecoder(bytes.NewReader(content))
	dec.UseNumber()
	var root any
	if err := dec.Decode(&root); err != nil {
		return Result{}, errors.New("governance: output with field labels is not valid JSON")
	}
	if dec.More() {
		return Result{}, errors.New("governance: output with field labels has trailing data")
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
	for i, f := range fields {
		if !f.Forbidden {
			continue
		}
		for _, h := range Find(root, parsed[i]) {
			h.Parent[h.Key] = Placeholder(parsed[i].Name())
			res.Forbidden = append(res.Forbidden, h.Path)
		}
	}
	slices.Sort(res.Forbidden)
	for i, f := range fields {
		if f.Forbidden {
			continue
		}
		for _, h := range Find(root, parsed[i]) {
			b, err := json.Marshal(h.Parent[h.Key])
			if err != nil {
				return Result{}, fmt.Errorf("governance: field %s: %w", h.Path, err)
			}
			res.Children = append(res.Children, Child{Path: h.Path, Field: f.Path, Content: b, Key: f.Key})
		}
	}
	slices.SortFunc(res.Children, func(a, b Child) int {
		if a.Path != b.Path {
			if a.Path < b.Path {
				return -1
			}
			return 1
		}
		return 0
	})
	out, err := json.Marshal(root)
	if err != nil {
		return Result{}, fmt.Errorf("governance: re-encode: %w", err)
	}
	res.Content = out
	return res, nil
}
