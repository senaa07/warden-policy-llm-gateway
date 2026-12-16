package pipeline

import (
	"encoding/json"
	"testing"
)

// A {"ref"} object nested in a literal is literal data: only top-level refs resolve.
func TestResolveArgsNestedRefIsLiteral(t *testing.T) {
	nested := json.RawMessage(`{"note":{"ref":"v_00000000000000000000000000"}}`)
	c := &Call{
		Req:  Request{Args: map[string]ArgSpec{"a": {Literal: nested, HasLiteral: true}, "b": {Ref: "v_x"}}},
		Args: map[string]*argInfo{"a": {Literal: true, JSON: map[string]any{"note": map[string]any{"ref": "v_0"}}}, "b": {ValueID: "v_x", JSON: "plain"}},
	}
	got := resolveArgs(c)
	if string(got["a"].(json.RawMessage)) != string(nested) || got["b"] != "plain" {
		t.Fatalf("%v", got)
	}
	if ps := parentsOf(c); len(ps) != 1 || ps[0] != "v_x" {
		t.Fatalf("parents %v", ps)
	}
}
