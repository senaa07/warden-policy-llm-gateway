package governance

import (
	"sort"
	"strings"
)

// Redact replaces every occurrence of any secret in s with the placeholder "<tag/>" in one
// left-to-right pass (longest match first at each position), so a placeholder is never itself
// rescanned. An empty secret is ignored. It reports whether anything changed.
func Redact(s string, secrets []string, tag string) (string, bool) {
	ph := Placeholder(tag)
	sec := make([]string, 0, len(secrets))
	for _, x := range secrets {
		if x != "" {
			sec = append(sec, x)
		}
	}
	sort.SliceStable(sec, func(i, j int) bool { return len(sec[i]) > len(sec[j]) })
	var b strings.Builder
	changed := false
	for i := 0; i < len(s); {
		matched := false
		for _, x := range sec {
			if strings.HasPrefix(s[i:], x) {
				b.WriteString(ph)
				i += len(x)
				matched, changed = true, true
				break
			}
		}
		if !matched {
			b.WriteByte(s[i])
			i++
		}
	}
	return b.String(), changed
}

// RedactAny applies Redact to every string leaf (and object key values) of a decoded JSON value.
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
		for k, e := range t {
			var c bool
			out[k], c = RedactAny(e, secrets, tag)
			changed = changed || c
		}
		return out, changed
	}
	return v, false
}
