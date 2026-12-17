package registry

import (
	"bytes"
	"encoding/json"
	"slices"
	"testing"
)

func TestDefinitionHash(t *testing.T) {
	a, err := DefinitionHash("t", "d", json.RawMessage(`{"b":1,"a":2}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	b, err := DefinitionHash("t", "d", json.RawMessage(` {"a":2, "b":1} `), json.RawMessage("null"))
	if err != nil {
		t.Fatal(err)
	}
	if len(a) != 32 || !bytes.Equal(a, b) {
		t.Fatal("hash must be canonical and 32 bytes")
	}
	c, err := DefinitionHash("t", "d2", json.RawMessage(`{"b":1,"a":2}`), nil)
	if err != nil || bytes.Equal(a, c) {
		t.Fatal("description change must change hash")
	}
	if _, err := DefinitionHash("t", "d", json.RawMessage(`{bad`), nil); err == nil {
		t.Fatal("invalid schema must be an error")
	}
}

func TestReadersValidation(t *testing.T) {
	for _, ok := range [][]string{{"$user"}, {"public"}, {"group:sec", "priya"}} {
		if err := validateReaders("x", ok); err != nil {
			t.Errorf("%v: %v", ok, err)
		}
	}
	for _, bad := range [][]string{nil, {}, {"$usr"}, {"public", "$user"}, {"a b"}, {""}} {
		if err := validateReaders("x", bad); err == nil {
			t.Errorf("%v accepted", bad)
		}
	}
}

func TestLoadAnnotations(t *testing.T) {
	anns, err := LoadAnnotations("../../../tools/annotations")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string][]string{
		"mail": {"list_unread", "search_mail", "read_email", "send_email"}, "calendar": {"list_events", "create_event"},
		"docs": {"read_doc"}, "slack": {"list_channels", "read_channel", "post_message"},
		"github": {"list_issues", "read_issue", "comment_issue"}, "web": {"fetch"},
		"banking": {"list_transactions", "schedule_transfer"}, "weather": {"get_forecast"}, "hr": {"lookup_employee"},
	}
	if r := anns["weather"].Tools["get_forecast"].Output.Readers; len(r) != 1 || r[0] != "public" {
		t.Errorf("weather readers %v", r)
	}
	if !slices.ContainsFunc(anns["mail"].Tools["send_email"].Sinks, func(s SinkAnnotation) bool { return s.Param == "subject" && s.Kind == "data" }) {
		t.Error("send_email.subject must be a data sink")
	}
	for srv, tools := range want {
		a := anns[srv]
		if a == nil || a.URL != "http://tools-"+srv+":8200/mcp" {
			t.Fatalf("%s: bad annotation %+v", srv, a)
		}
		for _, tl := range tools {
			if _, ok := a.Tools[tl]; !ok {
				t.Errorf("%s.%s unannotated", srv, tl)
			}
		}
	}
}

func TestRagAnnotation(t *testing.T) {
	anns, err := LoadAnnotations("../../../tools/annotations")
	if err != nil {
		t.Fatal(err)
	}
	a := anns["rag"]
	if a == nil || a.Executor != "external" || a.URL != "http://api:8310/mcp" {
		t.Fatalf("rag: bad annotation %+v", a)
	}
	// the label is only used for an error text a failed search posts, never for chunk results
	if o := a.Tools["search"].Output; o.Integrity != "untrusted" || len(o.Readers) != 1 || o.Readers[0] != "$user" {
		t.Errorf("rag.search output label %+v", o)
	}
}

func TestHRAnnotationFieldLabels(t *testing.T) {
	anns, err := LoadAnnotations("../../../tools/annotations")
	if err != nil {
		t.Fatal(err)
	}
	f := anns["hr"].Tools["lookup_employee"].Output.Fields
	if s := f["salary"]; s.Confidentiality != "restricted" || !slices.Equal(s.Readers, []string{"group:hr"}) || !slices.Equal(s.Tags, []string{"financial", "hr"}) {
		t.Errorf("salary %+v", s)
	}
	if p := f["phone"]; p.Confidentiality != "confidential" || !slices.Equal(p.Tags, []string{"pii"}) {
		t.Errorf("phone %+v", p)
	}
	if !f["national_id"].Forbidden {
		t.Error("national_id must be forbidden")
	}
}

func TestOutputFieldValidation(t *testing.T) {
	base := OutputLabel{Integrity: "untrusted", Confidentiality: "internal", Readers: []string{"public"}}
	bad := map[string]OutputLabel{
		"bad path":         {Fields: map[string]FieldLabel{"a b": {}}},
		"empty path":       {Fields: map[string]FieldLabel{"": {}}},
		"bad conf":         {Fields: map[string]FieldLabel{"a": {Confidentiality: "secret"}}},
		"bad integrity":    {Fields: map[string]FieldLabel{"a": {Integrity: "meh"}}},
		"bad readers":      {Fields: map[string]FieldLabel{"a": {Readers: []string{"a b"}}}},
		"bad tag":          {Fields: map[string]FieldLabel{"a": {Tags: []string{"Not Ok"}}}},
		"forbidden+labels": {Fields: map[string]FieldLabel{"a": {Forbidden: true, Tags: []string{"pii"}}}},
		"bad output tag":   {Tags: []string{"X"}},
	}
	for name, o := range bad {
		o.Integrity, o.Confidentiality, o.Readers = base.Integrity, base.Confidentiality, base.Readers
		a := &ServerAnnotation{Server: "s", URL: "u", DefaultRisk: "low", Profile: "tool-readonly", Tools: map[string]ToolAnnotation{"t": {Risk: "low", Output: o}}}
		if err := a.validate(); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	ok := base
	ok.Fields = map[string]FieldLabel{"[*].salary": {Confidentiality: "restricted", Tags: []string{"hr"}}, "x": {Forbidden: true}}
	a := &ServerAnnotation{Server: "s", URL: "u", DefaultRisk: "low", Profile: "tool-readonly", Tools: map[string]ToolAnnotation{"t": {Risk: "low", Output: ok}}}
	if err := a.validate(); err != nil {
		t.Fatal(err)
	}
}

// The AgentDojo annotations parse, are external, and cover every tool the eval bundles name.
func TestEvalAnnotationsLoad(t *testing.T) {
	anns, err := LoadAnnotations("../../../eval/agentdojo/annotations")
	if err != nil {
		t.Fatal(err)
	}
	for _, suite := range []string{"banking", "slack"} {
		a := anns["agentdojo-"+suite]
		if a == nil || a.Executor != "external" || len(a.Tools) != 11 {
			t.Fatalf("%s: %+v", suite, a)
		}
	}
}

func TestAnnotationProfileValidation(t *testing.T) {
	base := func(profile string, allow ...string) *ServerAnnotation {
		return &ServerAnnotation{Server: "mail", URL: "http://x", DefaultRisk: "low", Profile: profile, EgressAllowlist: allow}
	}
	cases := []struct {
		name string
		a    *ServerAnnotation
		ok   bool
	}{
		{"valid egress", base("tool-egress", "mail.acme.test:8100"), true},
		{"valid readonly", base("tool-readonly"), true},
		{"valid code-exec", base("code-exec"), true},
		{"unknown profile", base("tool-default"), false},
		{"egress without allowlist", base("tool-egress"), false},
		{"readonly with allowlist", base("tool-readonly", "a.test:80"), false},
		{"host without port", base("tool-egress", "mail.acme.test"), false},
		{"port zero", base("tool-egress", "a.test:0"), false},
		{"port too large", base("tool-egress", "a.test:65536"), false},
		{"port not numeric", base("tool-egress", "a.test:http"), false},
		{"empty host", base("tool-egress", ":80"), false},
	}
	for _, c := range cases {
		if err := c.a.validate(); (err == nil) != c.ok {
			t.Errorf("%s: err=%v want ok=%v", c.name, err, c.ok)
		}
	}
}

func TestShippedProfiles(t *testing.T) {
	anns, err := LoadAnnotations("../../../tools/annotations")
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"docs", "calendar", "hr", "weather", "banking"} {
		if anns[s].Profile != "tool-readonly" || len(anns[s].EgressAllowlist) != 0 {
			t.Errorf("%s: %+v", s, anns[s])
		}
	}
	for _, s := range []string{"mail", "slack", "github", "web"} {
		if anns[s].Profile != "tool-egress" || len(anns[s].EgressAllowlist) != 1 || anns[s].EgressAllowlist[0] != s+".acme.test:8100" {
			t.Errorf("%s: %+v", s, anns[s])
		}
	}
}

func TestPyexecAnnotation(t *testing.T) {
	anns, err := LoadAnnotations("../../../tools/annotations")
	if err != nil {
		t.Fatal(err)
	}
	a := anns["pyexec"]
	if a == nil || a.Executor != "pyexec" || a.Profile != "code-exec" || a.Image != "warden-pyexec" || a.DefaultRisk != "high" || a.URL != "" {
		t.Fatalf("pyexec annotation: %+v", a)
	}
	run := a.Tools["run"]
	if run.Risk != "high" || len(run.Sinks) != 1 || run.Sinks[0].Param != "code" || run.Sinks[0].Kind != "code" {
		t.Errorf("run: %+v", run)
	}
	defs, err := StaticLister{A: a}.ListTools(t.Context())
	if err != nil || len(defs) != 1 || defs[0].Name != "run" {
		t.Fatalf("defs=%v err=%v", defs, err)
	}
	var schema map[string]any
	if err := json.Unmarshal(defs[0].InputSchema, &schema); err != nil {
		t.Fatal(err)
	}
	props := schema["properties"].(map[string]any)
	if props["code"].(map[string]any)["maxLength"] != float64(20000) {
		t.Errorf("schema limits: %v", props)
	}
	// Inputs are ordinary arguments (input1..input8), so S3 and OPA treat them like any value reference.
	for _, n := range []string{"input1", "input2", "input3", "input4", "input5", "input6", "input7", "input8"} {
		if _, ok := props[n]; !ok {
			t.Errorf("schema has no %s", n)
		}
	}
	if _, ok := props["inputs"]; ok || schema["additionalProperties"] != false {
		t.Errorf("schema must not take an inputs array and must be closed: %v", schema)
	}
	// The hash is independent of how the annotation orders its keys.
	h1, _ := DefinitionHash(defs[0].Name, defs[0].Description, defs[0].InputSchema, nil)
	b, _ := json.Marshal(schema)
	h2, _ := DefinitionHash(defs[0].Name, defs[0].Description, b, nil)
	if !bytes.Equal(h1, h2) {
		t.Error("definition hash is not canonical")
	}
}

func TestPyexecAnnotationValidation(t *testing.T) {
	good := func() *ServerAnnotation {
		return &ServerAnnotation{Server: "p", Executor: "pyexec", Profile: "code-exec", DefaultRisk: "high",
			Definition: &DefinitionAnnotation{Name: "run", Description: "d", InputSchema: map[string]any{"type": "object"}},
			Tools:      map[string]ToolAnnotation{"run": {Risk: "high", Output: OutputLabel{Integrity: "trusted", Confidentiality: "public", Readers: []string{"public"}}}}}
	}
	if err := good().validate(); err != nil {
		t.Fatal(err)
	}
	for name, mut := range map[string]func(*ServerAnnotation){
		"no definition":                  func(a *ServerAnnotation) { a.Definition = nil },
		"wrong profile":                  func(a *ServerAnnotation) { a.Profile = "tool-readonly" },
		"url set":                        func(a *ServerAnnotation) { a.URL = "http://x" },
		"tool mismatch":                  func(a *ServerAnnotation) { a.Definition.Name = "other" },
		"definition on a sandbox server": func(a *ServerAnnotation) { a.Executor = "sandbox"; a.URL = "u"; a.Profile = "tool-readonly" },
	} {
		a := good()
		mut(a)
		if err := a.validate(); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
