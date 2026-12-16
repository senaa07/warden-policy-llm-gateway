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
		"docs": {"search_docs", "read_doc"}, "slack": {"list_channels", "read_channel", "post_message"},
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
		a := &ServerAnnotation{Server: "s", URL: "u", DefaultRisk: "low", Tools: map[string]ToolAnnotation{"t": {Risk: "low", Output: o}}}
		if err := a.validate(); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	ok := base
	ok.Fields = map[string]FieldLabel{"[*].salary": {Confidentiality: "restricted", Tags: []string{"hr"}}, "x": {Forbidden: true}}
	a := &ServerAnnotation{Server: "s", URL: "u", DefaultRisk: "low", Tools: map[string]ToolAnnotation{"t": {Risk: "low", Output: ok}}}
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
