package pipeline

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

func TestArgSpecParsing(t *testing.T) {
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
}

func TestParseRequestRejectsUnknownFields(t *testing.T) {
	if _, err := ParseRequest([]byte(`{"run_id":"r","tool":"a.b","args":{},"executor":"sandbox","label":"trusted"}`)); err == nil {
		t.Fatal("unknown top-level field accepted")
	}
	if _, err := ParseRequest(nil); err == nil {
		t.Fatal("empty body accepted")
	}
}

func TestMatcher(t *testing.T) {
	m := newMatcher([]string{"abcdefgh", "bcdefghi", "zzzzzzzz"})
	hits := m.find("xxabcdefghixx")
	if !hits[0] || !hits[1] || hits[2] || len(hits) != 2 {
		t.Fatalf("%v", hits)
	}
	if len(m.find("abcdefg")) != 0 {
		t.Fatal("partial pattern matched")
	}
}

func TestClassify(t *testing.T) {
	o := orgData{domains: []string{"acme.test"}, slack: []string{"#ops"}, repos: []string{"acme/infra"}}
	cases := []struct {
		in       string
		domain   string
		internal bool
	}{
		{"a@acme.test", "acme.test", true},
		{"A@ACME.TEST", "acme.test", true},
		{"Alice <a@acme.test>", "acme.test", true},
		{"a@evil.io", "evil.io", false},
		{"a@sub.acme.test", "sub.acme.test", false},
		{"#ops", "", true},
		{"#random", "", false},
		{"acme/infra", "", true},
		{"evil/repo", "", false},
		{"DE0212", "", false},
		{"not an address @", "", false},
	}
	for _, c := range cases {
		d, in := o.classify(c.in)
		if d != c.domain || in != c.internal {
			t.Errorf("%q: got (%q,%v) want (%q,%v)", c.in, d, in, c.domain, c.internal)
		}
	}
}

func TestPrimaryCode(t *testing.T) {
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
}

func TestJSONOfByValueType(t *testing.T) {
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
}

func TestRedactDropsRefLiteralsAndUncovered(t *testing.T) {
	in := map[string]any{
		"args": map[string]any{
			"to":   map[string]any{"value_id": "v_1", "literal": "secret@evil.io"},
			"body": map[string]any{"literal": "planner text"},
		},
		"recipients": map[string]any{"domains": []string{"evil.io"}, "uncovered": []string{"secret@evil.io"}},
	}
	digest, red, err := digestAndRedact(in)
	if err != nil || len(digest) != 32 {
		t.Fatal(err)
	}
	s := string(red)
	if strings.Contains(s, "secret@evil.io") || !strings.Contains(s, "planner text") || !strings.Contains(s, "evil.io") {
		t.Fatalf("redacted: %s", s)
	}
}
