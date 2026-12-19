package governance

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestParsePathAndMarshal(t *testing.T) {
	t.Run("ParsePath", func(t *testing.T) {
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
	})
	t.Run("MarshalDoesNotEscapeHTML", func(t *testing.T) {
		b, _ := Marshal(map[string]any{"a": "<x/>"})
		if string(b) != `{"a":"<x/>"}` {
			t.Fatalf("%s", b)
		}
	})
}

func TestProcess(t *testing.T) {
	t.Run("ProcessForbiddenAndChildren", func(t *testing.T) {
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
		if len(res.Mismatch) == 0 {
			t.Fatal("the absent path 'missing' must be a shape mismatch")
		}
		if len(res.Children) != 2 || res.Children[0].Path != "[0].salary" || string(res.Children[1].Content) != "200" || res.Children[0].Key != "sal" {
			t.Fatalf("children %+v", res.Children)
		}
	})
	t.Run("ProcessFailsClosed", func(t *testing.T) {
		// Non-JSON output of a tool with a forbidden field is withheld, never kept.
		r, err := Process([]byte("plain text AB123"), []Field{{Path: "x", Forbidden: true}})
		if err != nil || !r.NotJSON || string(r.Content) != Withheld || len(r.Mismatch) == 0 {
			t.Fatalf("%+v %v", r, err)
		}
		// A JSON string literal or scalar is as opaque as text; trailing brackets are junk.
		for _, in := range []string{`"AB123"`, `42`, `"{\"national_id\":\"AB123\"}"`, `{"a":1}] AB123`} {
			if r, err := Process([]byte(in), []Field{{Path: "national_id", Forbidden: true}}); err != nil || !r.NotJSON || string(r.Content) != Withheld {
				t.Fatalf("%s: %+v %v", in, r, err)
			}
		}
		// JSON documents inside string values are scrubbed in place, nested wrappers included; too deep fails closed.
		for _, in := range []string{`{"result":"{\"national_id\":\"AB123\"}","x":1}`, `{"Result":["[{\"National_ID\":\"AB123\"}]"]}`,
			`{"a":{"b":"\"{\\\"national_id\\\":\\\"AB123\\\"}\""}}`} {
			r, err := Process([]byte(in), []Field{{Path: "national_id", Forbidden: true}})
			if err != nil || r.NotJSON || strings.Contains(string(r.Content), "AB123") || len(r.Forbidden) == 0 {
				t.Fatalf("%s: %+v %v", in, r, err)
			}
		}
		for _, k := range []int{4, 5, 6} {
			deep := `{"national_id":"AB123"}`
			for range k {
				b, _ := Marshal(deep)
				deep = string(b)
			}
			r, err := Process([]byte(`{"r":`+deep+`}`), []Field{{Path: "national_id", Forbidden: true}})
			withheld := string(r.Content) == Withheld
			if err != nil || withheld != (k > 4) || strings.Contains(string(r.Content), "AB123") {
				t.Fatalf("depth %d: %+v %v", k, r, err)
			}
		}
		// A string that is not one strict JSON document and names a forbidden field (any case) is
		// withheld whole, wherever it sits; valid JSON followed by trailing data always is.
		for name, in := range map[string]string{
			"ndjson":         `{"national_id":"AB123"}` + "\n" + `{"national_id":"AB456"}`,
			"python repr":    `{'national_id': 'AB123'}`,
			"trailing comma": `{"national_id":"AB123",}`,
			"leading text":   `Record: {"national_id":"AB123"}`,
			"bom":            "\ufeff" + `{"NATIONAL_ID":"AB123"}`,
			"trailing text":  `{"national_id":"AB123"} trailing`,
			"trailing json":  `{"a":1} {"b":2}`,
			"plain text":     `see National_ID AB123`,
		} {
			b, _ := Marshal(map[string]any{"result": in, "x": 1})
			r, err := Process(b, []Field{{Path: "national_id", Forbidden: true}})
			if err != nil || !r.NotJSON || string(r.Content) != Withheld {
				t.Fatalf("%s: %+v %v", name, r, err)
			}
		}
		// Benign text, and JSON with nothing to remove, stays byte for byte.
		keep := map[string]string{"text": "hello AB123", "spaced json": `{"b": 1,  "a": [1, 2]}`, "literal": `"hi"`, "brace text": `{not json}`}
		for name, in := range keep {
			b, _ := Marshal(map[string]any{"result": in, "x": 1})
			r, err := Process(b, []Field{{Path: "national_id", Forbidden: true}})
			var got map[string]any
			if err != nil || r.NotJSON || json.Unmarshal(r.Content, &got) != nil || got["result"] != in {
				t.Fatalf("%s: %+v %v", name, r, err)
			}
		}
		// Without a forbidden field the text is kept but flagged so the caller labels it conservatively.
		r, err = Process([]byte(`{"a":1} junk`), []Field{{Path: "a"}})
		if err != nil || !r.NotJSON || len(r.Mismatch) == 0 || string(r.Content) != `{"a":1} junk` {
			t.Fatalf("%+v %v", r, err)
		}
		r, err = Process([]byte("anything"), nil)
		if err != nil || string(r.Content) != "anything" {
			t.Fatal("no fields must pass the content through")
		}
	})
	t.Run("ProcessShapeMismatchesFailClosed", func(t *testing.T) {
		fields := []Field{{Path: "national_id", Forbidden: true}, {Path: "salary", Key: "s"}}
		cases := map[string]string{
			"array vs object":  `[{"national_id":"AB123","salary":1}]`,
			"wrapper":          `{"employee":{"national_id":"AB123","salary":1}}`,
			"case variant":     `{"National_ID":"AB123","salary":1}`,
			"scalar in middle": `{"national_id":"AB123"}`,
			"deep nested":      `{"a":{"b":[{"nationalId":"x","NATIONAL_ID":"AB123"}]},"salary":2}`,
		}
		for name, in := range cases {
			res, err := Process([]byte(in), fields)
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			if strings.Contains(string(res.Content), "AB123") {
				t.Errorf("%s: raw id kept: %s", name, res.Content)
			}
			if name != "case variant" && len(res.Mismatch) == 0 {
				t.Errorf("%s: no mismatch recorded", name)
			}
			if len(res.Forbidden) == 0 {
				t.Errorf("%s: nothing replaced", name)
			}
		}
		// A case variant of an exact path is matched without a mismatch.
		res, _ := Process([]byte(`{"National_ID":"AB123","Salary":5}`), fields)
		if len(res.Mismatch) != 0 || len(res.Children) != 1 || string(res.Children[0].Content) != "5" {
			t.Fatalf("%+v", res)
		}
		// An object where an array was declared.
		res, _ = Process([]byte(`{"x":{"national_id":"AB123"}}`), []Field{{Path: "[*].national_id", Forbidden: true}})
		if len(res.Mismatch) == 0 || strings.Contains(string(res.Content), "AB123") {
			t.Fatalf("%+v", res)
		}
	})
	t.Run("ProcessBoundsFanOut", func(t *testing.T) {
		var sb strings.Builder
		sb.WriteString("[")
		for i := 0; i <= MaxChildren; i++ {
			if i > 0 {
				sb.WriteString(",")
			}
			sb.WriteString(`{"s":1,"id":"X"}`)
		}
		sb.WriteString("]")
		if _, err := Process([]byte(sb.String()), []Field{{Path: "[*].s"}}); err == nil {
			t.Fatal("too many children accepted")
		}
		res, err := Process([]byte(sb.String()), []Field{{Path: "[*].id", Forbidden: true}})
		if err != nil || len(res.Forbidden) != maxReasons || res.ForbiddenMore != MaxChildren+1-maxReasons {
			t.Fatalf("%v %d %d", err, len(res.Forbidden), res.ForbiddenMore)
		}
	})
	t.Run("ProcessAlwaysScrubsNestedForbiddenKeys", func(t *testing.T) {
		res, err := Process([]byte(`{"national_id":"AB1","salary":2,"manager":{"NATIONAL_ID":"CD2"},"all":[{"National_Id":"EF3"}]}`),
			[]Field{{Path: "national_id", Forbidden: true}, {Path: "salary"}})
		if err != nil {
			t.Fatal(err)
		}
		for _, raw := range []string{"AB1", "CD2", "EF3"} {
			if strings.Contains(string(res.Content), raw) {
				t.Fatalf("%s kept: %s", raw, res.Content)
			}
		}
		if len(res.Mismatch) != 0 || len(res.Forbidden) != 3 {
			t.Fatalf("%+v", res)
		}
	})
}

func TestRedaction(t *testing.T) {
	t.Run("Redact", func(t *testing.T) {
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
	})
	t.Run("RedactMergesOverlapsAndIgnoresCase", func(t *testing.T) {
		got, ch := Redact("xABCDx", []string{"abc", "bcd"}, "pii")
		if !ch || got != "x<pii/>x" {
			t.Fatalf("got %q", got)
		}
		if got, _ := Redact("Call +49 151", []string{"CALL"}, "pii"); got != "<pii/> +49 151" {
			t.Fatalf("got %q", got)
		}
	})
	t.Run("ResidualSeesEncodedAndCaseVariants", func(t *testing.T) {
		secrets := []string{"+49 151 5550 0102"}
		if !Residual("https://x/?q=%2B49%20151%205550%200102", secrets, "pii") {
			t.Fatal("percent-encoded occurrence missed")
		}
		if !Residual(map[string]any{"k": []any{"%252B49%2520151%25205550%25200102"}}, secrets, "pii") {
			t.Fatal("double-encoded occurrence missed")
		}
		if Residual("call <pii/> now", []string{"pii"}, "pii") {
			t.Fatal("the placeholder itself must not count")
		}
		if Residual("nothing here", secrets, "pii") {
			t.Fatal("false positive")
		}
	})
	t.Run("RedactAnyRedactsDataKeys", func(t *testing.T) {
		v, ch := RedactAny(map[string]any{"call +49 151 5550 0102": "x", "b": "y"}, []string{"+49 151 5550 0102"}, "pii")
		m := v.(map[string]any)
		if !ch || m["call <pii/>"] != "x" || m["b"] != "y" {
			t.Fatalf("%v", v)
		}
		// two keys that collapse to the same placeholder stay distinct
		v, _ = RedactAny(map[string]any{"+49 1": 1, "+49 1 ": 2}, []string{"+49 1"}, "pii")
		if len(v.(map[string]any)) != 2 {
			t.Fatalf("keys merged: %v", v)
		}
		if !Residual(map[string]any{"k%2B49%201": 1}, []string{"+49 1"}, "pii") {
			t.Fatal("encoded key residue missed")
		}
	})
}
