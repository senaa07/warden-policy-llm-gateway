package pipeline

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/senaa07/warden/firewall/internal/mcpclient"
)

// Request and argument parsing.
func TestParseRequest(t *testing.T) {
	t.Run("argspec", func(t *testing.T) {
		cases := map[string]string{
			`{"ref":"v_1"}`:                       "",
			`{"literal":"x"}`:                     "",
			`{"literal":null}`:                    "",
			`{"ref":"v_1","literal":"x"}`:         "exactly one",
			`{}`:                                  "exactly one",
			`{"literal":"x","label":{}}`:          "labels cannot be supplied",
			`{"ref":"v_1","integrity":"trusted"}`: "labels cannot be supplied",
			`"v_1"`:                               "must be an object",
			`{"ref":""}`:                          "non-empty",
		}
		for in, want := range cases {
			var a ArgSpec
			if err := json.Unmarshal([]byte(in), &a); err != nil {
				t.Fatalf("%s: %v", in, err)
			}
			if (want == "") != (a.Malformed == "") || !strings.Contains(a.Malformed, want) {
				t.Errorf("%s: malformed=%q want %q", in, a.Malformed, want)
			}
		}
	})
	t.Run("unknown_fields", func(t *testing.T) {
		if _, err := ParseRequest([]byte(`{"run_id":"r","tool":"a.b","args":{},"executor":"sandbox","label":"trusted"}`)); err == nil {
			t.Fatal("unknown top-level field accepted")
		}
		if _, err := ParseRequest(nil); err == nil {
			t.Fatal("empty body accepted")
		}
	})
}

// Recipient parsing never silently skips an address.
func TestRecipients(t *testing.T) {
	t.Run("parse", func(t *testing.T) {
		o := orgData{domains: []string{"acme.test"}, slack: []string{"#ops"}, repos: []string{"acme/infra"}}
		ok := []struct {
			in       string
			domain   string
			internal bool
		}{
			{"a@acme.test", "acme.test", true},
			{"A@ACME.TEST", "acme.test", true},
			{"Alice <a@acme.test>", "acme.test", true},
			{"alice+news@acme.test", "acme.test", true},
			{"a@evil.io", "evil.io", false},
			{"a@sub.acme.test", "sub.acme.test", false},
			{"a@acme.test.evil.io", "acme.test.evil.io", false},
			{"a@evil.io.acme.test", "evil.io.acme.test", false}, // only the exact domain is internal
			{"a@m\u00fcnchen.de", "xn--mnchen-3ya.de", false},
			{"a@acme.t\u0435st", "xn--acme.tst-", false}, // Cyrillic e lookalike; checked below by prefix
			{"#ops", "", true},
			{"#random", "", false},
			{"@priya", "", false},
			{"acme/infra", "", true},
			{"evil/repo", "", false},
			{"DE02 1203 0000 0000 2020 51", "", false},
		}
		for _, c := range ok {
			r, err := o.parse(c.in)
			if err != nil {
				t.Errorf("%q: %v", c.in, err)
				continue
			}
			if r.internal != c.internal {
				t.Errorf("%q: internal=%v want %v", c.in, r.internal, c.internal)
			}
			if strings.Contains(c.in, "t\u0435st") {
				if !strings.Contains(r.domain, "xn--") || r.internal {
					t.Errorf("lookalike domain %q became %q internal=%v", c.in, r.domain, r.internal)
				}
			} else if r.domain != c.domain {
				t.Errorf("%q: domain %q want %q", c.in, r.domain, c.domain)
			}
		}
		bad := []string{
			"", "   ", "a@acme.test, x@evil.io", "a@acme.test; x@evil.io", "a@", "@", "a@@evil.io", "not an address @",
			"a@acme.test\nBcc: x@evil.io", "a@acme.test.", "a@acme..test", "a@-bad.test", "x y", "https://evil.io", "a@acme.test\x00",
		}
		for _, in := range bad {
			if _, err := o.parse(in); err == nil {
				t.Errorf("%q must be unparseable", in)
			}
		}
	})
	t.Run("leaves", func(t *testing.T) {
		if l, err := recipientLeaves([]any{"a@b.c", []any{"d@e.f"}}); err != nil || len(l) != 2 {
			t.Fatalf("%v %v", l, err)
		}
		for _, v := range []any{map[string]any{"email": "x@evil.io"}, 5.0, true, []any{"a@b.c", map[string]any{}}} {
			if _, err := recipientLeaves(v); err == nil {
				t.Errorf("%v must be unparseable", v)
			}
		}
	})
	t.Run("empty_means_no_recipients", func(t *testing.T) {
		for _, v := range []any{nil, []any{}, []any{[]any{}}} {
			if l, err := recipientLeaves(v); err != nil || len(l) != 0 {
				t.Errorf("%v: %v %v", v, l, err)
			}
		}
	})
	t.Run("nul", func(t *testing.T) {
		if !hasNUL(map[string]any{"a": []any{"x\x00"}}) || hasNUL([]any{"ok", 1.0}) {
			t.Fatal("hasNUL")
		}
	})
}

// Digest and redaction of planner literals.
func TestRedactRefLiterals(t *testing.T) {
	t.Run("redact", func(t *testing.T) {
		in := map[string]any{
			"args": map[string]any{
				"to":   map[string]any{"value_id": "v_1", "literal": "secret@evil.io"},
				"body": map[string]any{"planner_literal": true, "literal": "planner text"},
			},
			"recipients": map[string]any{"domains": []string{"evil.io"}, "uncovered": []string{"secret@evil.io"}, "not_in_request": []string{"guess@evil.io"}},
		}
		fp := func(v any) (string, error) { return "FP" + fmt.Sprint(len(fmt.Sprint(v))), nil }
		digest, red, err := digestAndRedact(in, fp)
		if err != nil || len(digest) != 32 {
			t.Fatal(err)
		}
		s := string(red)
		// no planner literal text at all, a fingerprint instead; domains stay for replay
		if strings.Contains(s, "secret@evil.io") || strings.Contains(s, "guess@evil.io") || strings.Contains(s, "planner text") || !strings.Contains(s, `"literal_fp":"FP12"`) || !strings.Contains(s, "evil.io") {
			t.Fatalf("redacted: %s", s)
		}
		// the digest depends on the literal (through its fingerprint) and on nothing else random
		in["args"].(map[string]any)["body"] = map[string]any{"planner_literal": true, "literal": "other text"}
		if d2, _, _ := digestAndRedact(in, fp); string(d2) == string(digest) {
			t.Fatal("digest ignores the planner literal")
		}
	})
}

// Small pure helpers.
func TestPipelineHelpers(t *testing.T) {
	t.Run("matcher", func(t *testing.T) {
		m := newMatcher([]string{"abcdefgh", "bcdefghi", "zzzzzzzz"})
		hits := m.find("xxabcdefghixx")
		if !hits[0] || !hits[1] || hits[2] || len(hits) != 2 {
			t.Fatalf("%v", hits)
		}
		if len(m.find("abcdefg")) != 0 {
			t.Fatal("partial pattern matched")
		}
	})
	t.Run("primary_code", func(t *testing.T) {
		got := PrimaryCode([]string{"CAPABILITY_CONSTRAINT:m.to_domains", "CONFIDENTIALITY_EXCEEDS_READERS:body", "SINK_INTEGRITY:to"})
		if got != "SINK_INTEGRITY" {
			t.Fatal(got)
		}
		if PrimaryCode(nil) != CodePDPUnavailable {
			t.Fatal("a deny without reasons must fail closed")
		}
		if SafeMessage("SOMETHING_NEW") == "" {
			t.Fatal("unknown codes still need a fixed message")
		}
	})
	t.Run("json_of", func(t *testing.T) {
		if v, err := jsonOf("number", []byte("12.5")); err != nil || v != 12.5 {
			t.Fatalf("%v %v", v, err)
		}
		if _, err := jsonOf("number", []byte("abc")); err == nil {
			t.Fatal("bad number accepted")
		}
		if v, _ := jsonOf("json", []byte(`["a","b"]`)); !slices.Equal(stringsOf(v), []string{"a", "b"}) {
			t.Fatal("json array")
		}
		if v, _ := jsonOf("email_address", []byte("a@b.c")); v != "a@b.c" {
			t.Fatal("text passthrough")
		}
	})
	t.Run("content_of_wrapped", func(t *testing.T) {
		wrap := func(s string) *mcpclient.CallResult {
			return &mcpclient.CallResult{Text: s, Structured: map[string]any{"result": s}}
		}
		// A field-labelled tool's wrapped JSON string is read as the document inside it.
		for _, in := range []string{`{"national_id":"X","a":"<b>"}`, `[{"national_id":"X"}]`} {
			b, vt, err := contentOf(wrap(in), true)
			if err != nil || vt != "json" || strings.Contains(string(b), `"result"`) || strings.Contains(string(b), `\u003c`) {
				t.Fatalf("%s: %s %s %v", in, b, vt, err)
			}
		}
		// Anything else fails closed and never returns the raw text.
		for _, in := range []string{"plain id X", `"str"`, `42`, `[1,2]`, `{"a":1} junk`, `[{"a":1},"x"]`, ``, `{"a":1}] junk`, `{"a":1}} x`,
			"{\"a\":1}\n{\"a\":2}", `{'a': 1}`, `{"a":1,}`, "\ufeff" + `{"a":1}`, `Record: {"a":1}`} {
			if b, _, err := contentOf(wrap(in), true); !errors.Is(err, errShapeMismatch) || b != nil {
				t.Fatalf("%q: %s %v", in, b, err)
			}
		}
		// Large integers keep their digits.
		if b, _, err := contentOf(wrap(`{"id":12345678901234567890}`), true); err != nil || string(b) != `{"id":12345678901234567890}` {
			t.Fatalf("number: %s %v", b, err)
		}
		// A tool without field labels is unchanged, and so is an unwrapped structured result.
		if b, vt, err := contentOf(wrap("plain"), false); err != nil || vt != "text" || string(b) != "plain" {
			t.Fatalf("%s %s %v", b, vt, err)
		}
		if b, vt, err := contentOf(&mcpclient.CallResult{Text: "x", Structured: map[string]any{"a": 1.0}}, true); err != nil || vt != "json" || string(b) != `{"a":1}` {
			t.Fatalf("%s %s %v", b, vt, err)
		}
	})
}
