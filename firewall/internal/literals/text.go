package literals

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"
)

// TextOf is the text the classifier sees for a literal given as raw JSON: every string, number and
// object key, in a deterministic order (object keys sorted), one per line. Numbers are the decimal
// text as written, so a card or account number sent as a JSON number goes through the rules too.
func TextOf(raw []byte) (string, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return "", fmt.Errorf("literal is not JSON: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return "", fmt.Errorf("literal has trailing data")
	}
	var parts []string
	collect(v, &parts)
	return strings.Join(parts, "\n"), nil
}

func collect(v any, out *[]string) {
	switch t := v.(type) {
	case string:
		*out = append(*out, t)
	case json.Number:
		*out = append(*out, t.String())
	case []any:
		for _, e := range t {
			collect(e, out)
		}
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			*out = append(*out, k)
			collect(t[k], out)
		}
	}
}

// RedactSpans replaces, in text, every span the deterministic rules found for tag (a phone, an
// email, a card, an IBAN, a national ID, a money amount or a bundle literal_terms match whose tags
// include tag) with "<tag/>". replaced is false when no rule found a span for the tag: the caller
// then replaces the whole literal (the tag came from the model only).
func RedactSpans(text, tag string, b Bundle, recipient bool) (out string, replaced bool) {
	spans := tagSpans(text, tag, b, recipient)
	if len(spans) == 0 {
		return text, false
	}
	var sb strings.Builder
	last := 0
	for _, s := range spans {
		sb.WriteString(text[last:s[0]])
		sb.WriteString("<" + tag + "/>")
		last = s[1]
	}
	sb.WriteString(text[last:])
	return sb.String(), true
}

// StillTagged reports whether the deterministic rules still find something tagged tag in text: the
// residue check after RedactSpans.
func StillTagged(text, tag string, b Bundle, recipient bool) bool {
	return len(tagSpans(text, tag, b, recipient)) > 0
}

// tagSpans returns the merged, sorted spans of all findings that carry tag.
func tagSpans(text, tag string, b Bundle, recipient bool) [][2]int {
	var spans [][2]int
	for _, h := range append(detect(text, recipient), termHits(text, b.Terms)...) {
		if slices.Contains(h.tags, tag) {
			spans = append(spans, h.spans...)
		}
	}
	slices.SortFunc(spans, func(a, b [2]int) int { return a[0] - b[0] })
	var merged [][2]int
	for _, s := range spans {
		if n := len(merged); n > 0 && s[0] <= merged[n-1][1] {
			merged[n-1][1] = max(merged[n-1][1], s[1])
			continue
		}
		merged = append(merged, s)
	}
	return merged
}
