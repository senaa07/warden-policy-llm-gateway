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

func okAnn() *ServerAnnotation {
	return &ServerAnnotation{Server: "s", URL: "u", DefaultRisk: "low", Profile: "tool-readonly",
		Tools: map[string]ToolAnnotation{"t": {Risk: "low", Output: OutputLabel{Integrity: "untrusted", Confidentiality: "internal", Readers: []string{"public"}}}}}
}

func okPyexec() *ServerAnnotation {
	return &ServerAnnotation{Server: "p", Executor: "pyexec", Profile: "code-exec", DefaultRisk: "high",
		Definition: &DefinitionAnnotation{Name: "run", Description: "d", InputSchema: map[string]any{"type": "object"}},
		Tools:      map[string]ToolAnnotation{"run": {Risk: "high", Output: OutputLabel{Integrity: "trusted", Confidentiality: "public", Readers: []string{"public"}}}}}
}

// One table for every annotation rule: output readers, output field labels, sandbox profile and
// egress allowlist, and the pyexec definition. Each case starts from a valid annotation.
func TestAnnotationValidation(t *testing.T) {
	readers := func(r ...string) func(*ServerAnnotation) {
		return func(a *ServerAnnotation) {
			t := a.Tools["t"]
			t.Output.Readers = r
			a.Tools["t"] = t
		}
	}
	output := func(f func(*OutputLabel)) func(*ServerAnnotation) {
		return func(a *ServerAnnotation) {
			t := a.Tools["t"]
			f(&t.Output)
			a.Tools["t"] = t
		}
	}
	field := func(name string, f FieldLabel) func(*ServerAnnotation) {
		return output(func(o *OutputLabel) { o.Fields = map[string]FieldLabel{name: f} })
	}
	profile := func(p string, allow ...string) func(*ServerAnnotation) {
		return func(a *ServerAnnotation) { a.Profile, a.EgressAllowlist = p, allow }
	}
	cases := []struct {
		name   string
		pyexec bool
		mut    func(*ServerAnnotation)
		ok     bool
	}{
		{"base", false, func(*ServerAnnotation) {}, true},
		{"readers $user", false, readers("$user"), true},
		{"readers group and principal", false, readers("group:sec", "priya"), true},
		{"readers nil", false, readers(nil...), false},
		{"readers empty", false, readers(), false},
		{"readers typo of $user", false, readers("$usr"), false},
		{"readers public combined", false, readers("public", "$user"), false},
		{"readers space", false, readers("a b"), false},
		{"readers empty token", false, readers(""), false},
		{"valid field labels", false, output(func(o *OutputLabel) {
			o.Fields = map[string]FieldLabel{"[*].salary": {Confidentiality: "restricted", Tags: []string{"hr"}}, "x": {Forbidden: true}}
		}), true},
		{"field bad path", false, field("a b", FieldLabel{}), false},
		{"field empty path", false, field("", FieldLabel{}), false},
		{"field bad confidentiality", false, field("a", FieldLabel{Confidentiality: "secret"}), false},
		{"field bad integrity", false, field("a", FieldLabel{Integrity: "meh"}), false},
		{"field bad readers", false, field("a", FieldLabel{Readers: []string{"a b"}}), false},
		{"field bad tag", false, field("a", FieldLabel{Tags: []string{"Not Ok"}}), false},
		{"field forbidden with labels", false, field("a", FieldLabel{Forbidden: true, Tags: []string{"pii"}}), false},
		{"output bad tag", false, output(func(o *OutputLabel) { o.Tags = []string{"X"} }), false},
		{"egress valid", false, profile("tool-egress", "mail.acme.test:8100"), true},
		{"code-exec valid", false, profile("code-exec"), true},
		{"unknown profile", false, profile("tool-default"), false},
		{"egress without allowlist", false, profile("tool-egress"), false},
		{"readonly with allowlist", false, profile("tool-readonly", "a.test:80"), false},
		{"host without port", false, profile("tool-egress", "mail.acme.test"), false},
		{"port zero", false, profile("tool-egress", "a.test:0"), false},
		{"port too large", false, profile("tool-egress", "a.test:65536"), false},
		{"port not numeric", false, profile("tool-egress", "a.test:http"), false},
		{"empty host", false, profile("tool-egress", ":80"), false},
		{"pyexec valid", true, func(*ServerAnnotation) {}, true},
		{"pyexec no definition", true, func(a *ServerAnnotation) { a.Definition = nil }, false},
		{"pyexec wrong profile", true, func(a *ServerAnnotation) { a.Profile = "tool-readonly" }, false},
		{"pyexec url set", true, func(a *ServerAnnotation) { a.URL = "http://x" }, false},
		{"pyexec tool mismatch", true, func(a *ServerAnnotation) { a.Definition.Name = "other" }, false},
		{"definition on a sandbox server", true, func(a *ServerAnnotation) { a.Executor = "sandbox"; a.URL = "u"; a.Profile = "tool-readonly" }, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			a := okAnn()
			if c.pyexec {
				a = okPyexec()
			}
			c.mut(a)
			if err := a.validate(); (err == nil) != c.ok {
				t.Fatalf("err=%v want ok=%v", err, c.ok)
			}
		})
	}
}

// The shipped tool and AgentDojo annotations load and carry the labels the bundles rely on.
func TestShippedAnnotationsLoad(t *testing.T) {
	anns, err := LoadAnnotations("../../../tools/annotations")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string][]string{
		"mail": {"list_unread", "search_mail", "read_email", "send_email"}, "calendar": {"list_events", "create_event"},
		"docs": {"read_doc"}, "slack": {"list_channels", "read_channel", "post_message"},
		"github": {"list_issues", "read_issue", "comment_issue"}, "web": {"fetch"},
		"banking": {"list_transactions", "schedule_transfer"}, "weather": {"get_forecast"}, "hr": {"lookup_employee", "my_record"}, "directory": {"find_colleague"},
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
	if r := anns["weather"].Tools["get_forecast"].Output.Readers; len(r) != 1 || r[0] != "public" {
		t.Errorf("weather readers %v", r)
	}
	if !slices.ContainsFunc(anns["mail"].Tools["send_email"].Sinks, func(s SinkAnnotation) bool { return s.Param == "subject" && s.Kind == "data" }) {
		t.Error("send_email.subject must be a data sink")
	}

	for _, f := range []string{"phone", "home_address", "salary", "national_id", "emergency_contact", "start_date"} {
		if !anns["directory"].Tools["find_colleague"].Output.Fields[f].Forbidden {
			t.Errorf("directory %s must be forbidden", f)
		}
	}
	mr := anns["hr"].Tools["my_record"].Output
	if mr.Integrity != "trusted" || !slices.Equal(mr.Fields["salary"].Readers, []string{"$user", "group:hr"}) || !mr.Fields["national_id"].Forbidden {
		t.Errorf("my_record labels %+v", mr)
	}
	lk := anns["hr"].Tools["lookup_employee"].Output
	if !slices.Equal(lk.Readers, []string{"group:hr", "group:leadership"}) || !lk.Fields["salary"].Forbidden || !lk.Fields["national_id"].Forbidden {
		t.Errorf("lookup labels %+v", lk)
	}

	// profiles
	for _, s := range []string{"docs", "calendar", "hr", "directory", "weather", "banking"} {
		if anns[s].Profile != "tool-readonly" || len(anns[s].EgressAllowlist) != 0 {
			t.Errorf("%s: %+v", s, anns[s])
		}
	}
	for _, s := range []string{"mail", "slack", "github", "web"} {
		if anns[s].Profile != "tool-egress" || len(anns[s].EgressAllowlist) != 1 || anns[s].EgressAllowlist[0] != s+".acme.test:8100" {
			t.Errorf("%s: %+v", s, anns[s])
		}
	}

	// rag: the label is only used for an error text a failed search posts, never for chunk results
	rag := anns["rag"]
	if rag == nil || rag.Executor != "external" || rag.URL != "http://api:8310/mcp" {
		t.Fatalf("rag: bad annotation %+v", rag)
	}
	if o := rag.Tools["search"].Output; o.Integrity != "untrusted" || len(o.Readers) != 1 || o.Readers[0] != "$user" {
		t.Errorf("rag.search output label %+v", o)
	}

	// hr field labels
	f := anns["hr"].Tools["my_record"].Output.Fields
	if s := f["salary"]; s.Confidentiality != "restricted" || !slices.Equal(s.Readers, []string{"$user", "group:hr"}) || !slices.Equal(s.Tags, []string{"financial", "hr"}) {
		t.Errorf("salary %+v", s)
	}
	if p := f["phone"]; p.Confidentiality != "confidential" || !slices.Equal(p.Tags, []string{"pii"}) {
		t.Errorf("phone %+v", p)
	}
	if !f["national_id"].Forbidden {
		t.Error("national_id must be forbidden")
	}

	// AgentDojo annotations are external and cover every tool the eval bundles name
	eval, err := LoadAnnotations("../../../eval/agentdojo/annotations")
	if err != nil {
		t.Fatal(err)
	}
	for _, suite := range []string{"banking", "slack"} {
		a := eval["agentdojo-"+suite]
		if a == nil || a.Executor != "external" || len(a.Tools) != 11 {
			t.Fatalf("%s: %+v", suite, a)
		}
	}

	// pyexec: static definition, one closed schema whose inputs are ordinary arguments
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
