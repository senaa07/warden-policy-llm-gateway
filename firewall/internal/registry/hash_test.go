package registry

import (
	"bytes"
	"encoding/json"
	"testing"
)

func TestDefinitionHash(t *testing.T) {
	a := DefinitionHash("t", "d", json.RawMessage(`{"b":1,"a":2}`), nil)
	b := DefinitionHash("t", "d", json.RawMessage(` {"a":2, "b":1} `), json.RawMessage("null"))
	if len(a) != 32 || !bytes.Equal(a, b) {
		t.Fatal("hash must be canonical and 32 bytes")
	}
	if bytes.Equal(a, DefinitionHash("t", "d2", json.RawMessage(`{"b":1,"a":2}`), nil)) {
		t.Fatal("description change must change hash")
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
		"banking": {"list_transactions", "schedule_transfer"}, "weather": {"get_forecast"},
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
