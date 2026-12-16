package governance

import (
	"fmt"
	"net/url"
	"slices"
	"strings"
)

// asciiLower lowercases ASCII letters only, so byte offsets are preserved.
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

// Redact replaces every occurrence of any secret in s (ASCII case-insensitive) with the
// placeholder "<tag/>". Overlapping occurrences are merged into one replacement, so no fragment of
// a secret survives. An empty secret is ignored. It reports whether anything changed.
func Redact(s string, secrets []string, tag string) (string, bool) {
	low := asciiLower(s)
	type span struct{ a, b int }
	var spans []span
	for _, x := range secrets {
		if x == "" {
			continue
		}
		x = asciiLower(x)
		for from := 0; from < len(low); {
			i := strings.Index(low[from:], x)
			if i < 0 {
				break
			}
			spans = append(spans, span{from + i, from + i + len(x)})
			from += i + 1
		}
	}
	if len(spans) == 0 {
		return s, false
	}
	slices.SortFunc(spans, func(p, q span) int { return p.a - q.a })
	var b strings.Builder
	ph := Placeholder(tag)
	pos := 0
	for i := 0; i < len(spans); {
		a, e := spans[i].a, spans[i].b
		for i++; i < len(spans) && spans[i].a < e; i++ {
			e = max(e, spans[i].b)
		}
		b.WriteString(s[pos:a])
		b.WriteString(ph)
		pos = e
	}
	b.WriteString(s[pos:])
	return b.String(), true
}

// RedactAny applies Redact to every string leaf and every object key of a decoded JSON value and
// reports whether anything changed.
func RedactAny(v any, secrets []string, tag string) (any, bool) {
	switch t := v.(type) {
	case string:
		return Redact(t, secrets, tag)
	case []any:
		changed := false
		out := make([]any, len(t))
		for i, e := range t {
			var c bool
			out[i], c = RedactAny(e, secrets, tag)
			changed = changed || c
		}
		return out, changed
	case map[string]any:
		changed := false
		out := make(map[string]any, len(t))
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			nk, kc := Redact(k, secrets, tag) // data-keyed maps carry data in their keys too
			for i := 2; ; i++ {
				if _, taken := out[nk]; !taken {
					break
				}
				nk = fmt.Sprintf("%s#%d", nk, i) // two keys collapsed to the same placeholder
			}
			var c bool
			out[nk], c = RedactAny(t[k], secrets, tag)
			changed = changed || c || kc
		}
		return out, changed
	}
	return v, false
}

// forms returns s case-folded and with up to three rounds of percent-decoding (double encoding),
// the same normalisation the embedded-value detection uses.
func forms(s string) []string {
	out := []string{asciiLower(s)}
	for cur, i := s, 0; i < 3; i++ {
		u, err := url.PathUnescape(cur)
		if err != nil || u == cur {
			break
		}
		out, cur = append(out, asciiLower(u)), u
	}
	return out
}

// Residual reports whether any secret still occurs in v in a normalised form (case-folded,
// percent-decoded). Run it after redaction: a true result means tagged content is still there in a
// form the replacement could not remove, and the call must be denied. Placeholders are ignored.
func Residual(v any, secrets []string, tag string) bool {
	var texts []string
	var collect func(any)
	collect = func(v any) {
		switch t := v.(type) {
		case string:
			texts = append(texts, strings.ReplaceAll(t, Placeholder(tag), ""))
		case []any:
			for _, e := range t {
				collect(e)
			}
		case map[string]any:
			for k, e := range t {
				texts = append(texts, strings.ReplaceAll(k, Placeholder(tag), ""))
				collect(e)
			}
		}
	}
	collect(v)
	for _, t := range texts {
		for _, f := range forms(t) {
			for _, x := range secrets {
				if x != "" && strings.Contains(f, asciiLower(x)) {
					return true
				}
			}
		}
	}
	return false
}
