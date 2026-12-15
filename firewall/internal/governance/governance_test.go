package governance

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestParsePath(t *testing.T) {
	for _, ok := range []string{"salary", "[*].salary", "a.b", "a.[*].b"} {
		if _, err := ParsePath(ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "[*]", "a.", ".a", "a b", "a[0]", "a.[*]", "$.x"} {
		if _, err := ParsePath(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestProcessForbiddenAndChildren(t *testing.T) {
	in := `[{"name":"Ann","salary":100,"national_id":"AB123"},{"name":"Bo","salary":200,"national_id":"CD456"}]`
	res, err := Process([]byte(in), []Field{
		{Path: "[*].national_id", Forbidden: true},
		{Path: "[*].salary", Key: "sal"},
		{Path: "missing"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(res.Content), "AB123") || strings.Contains(string(res.Content), "CD456") {
		t.Fatalf("raw id survived: %s", res.Content)
	}
	var out []map[string]any
	if err := json.Unmarshal(res.Content, &out); err != nil || out[1]["national_id"] != "<national_id/>" {
		t.Fatalf("content %s err %v", res.Content, err)
	}
	if len(res.Forbidden) != 2 || res.Forbidden[0] != "[0].national_id" || res.Forbidden[1] != "[1].national_id" {
		t.Fatalf("forbidden %v", res.Forbidden)
	}
	if len(res.Children) != 2 || res.Children[0].Path != "[0].salary" || string(res.Children[1].Content) != "200" || res.Children[0].Key != "sal" {
		t.Fatalf("children %+v", res.Children)
	}
}

func TestProcessFailsClosed(t *testing.T) {
	if _, err := Process([]byte("plain text AB123"), []Field{{Path: "x", Forbidden: true}}); err == nil || strings.Contains(err.Error(), "AB123") {
		t.Fatalf("err %v", err)
	}
	if _, err := Process([]byte(`{"a":1} junk`), []Field{{Path: "a"}}); err == nil {
		t.Fatal("trailing data accepted")
	}
	r, err := Process([]byte("anything"), nil)
	if err != nil || string(r.Content) != "anything" {
		t.Fatal("no fields must pass the content through")
	}
}

func TestRedact(t *testing.T) {
	got, ch := Redact("call +49 170 111 or +49 170 111 22 now", []string{"+49 170 111", "+49 170 111 22"}, "pii")
	if !ch || got != "call <pii/> or <pii/> now" {
		t.Fatalf("got %q", got)
	}
	if got, ch := Redact("nothing", []string{"", "zzz"}, "pii"); ch || got != "nothing" {
		t.Fatal("changed")
	}
	// a secret that appears inside a placeholder must not be rescanned
	if got, _ := Redact("a pii b", []string{"a", "pii"}, "pii"); got != "<pii/> <pii/> b" {
		t.Fatalf("got %q", got)
	}
	v, ch := RedactAny(map[string]any{"k": []any{"x 555 y", 3.0}}, []string{"555"}, "pii")
	if !ch || v.(map[string]any)["k"].([]any)[0] != "x <pii/> y" {
		t.Fatalf("v %v", v)
	}
}
