package canon

import (
	"encoding/hex"
	"encoding/json"
	"testing"
)

// JCS canonicalisation, Go value handling, invalid input and SHA-256.
func TestCanon(t *testing.T) {
	t.Run("jcs", func(t *testing.T) {
		tests := []struct {
			name string
			in   string
			want string
		}{
			{"key order is by UTF-16 code unit", `{"b":1,"a":2,"aa":3,"é":4,"z":{"y":1,"x":2}}`, `{"a":2,"aa":3,"b":1,"z":{"x":2,"y":1},"é":4}`},
			{"whitespace dropped", " { \"a\" : [ 1 , 2 ] } ", `{"a":[1,2]}`},
			{"number forms", `[1E30, 4.50, 2e-3, 0.000000000000000000000000001, 1e21, 100, -0, 0.5e1, 333333333.33333329]`,
				`[1e+30,4.5,0.002,1e-27,1e+21,100,0,5,333333333.3333333]`},
			{"rfc8785 3.2.4 sample", `{"numbers":[333333333.33333329,1E30,4.50,2e-3,0.000000000000000000000000001],"string":"€$\u000F\u000aA'B\u0022\u005c\\\"/","literals":[null,true,false]}`,
				"{\"literals\":[null,true,false],\"numbers\":[333333333.3333333,1e+30,4.5,0.002,1e-27],\"string\":\"€$\\u000f\\nA'B\\\"\\\\\\\\\\\"/\"}"},
			{"unicode escapes decoded, controls escaped", `"é\u0001\t\u007f<>&"`, "\"é\\u0001\\t\x7f<>&\""},
			{"surrogate pair", `"😀"`, "\"😀\""},
		}
		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				got, err := JCS(json.RawMessage(tc.in))
				if err != nil {
					t.Fatal(err)
				}
				if string(got) != tc.want {
					t.Fatalf("got  %s\nwant %s", got, tc.want)
				}
			})
		}
	})

	t.Run("go values", func(t *testing.T) {
		got, err := JCS(map[string]any{"b": []int{2, 1}, "a": "<x>&", "n": 1.0})
		if err != nil {
			t.Fatal(err)
		}
		if want := `{"a":"<x>&","b":[2,1],"n":1}`; string(got) != want {
			t.Fatalf("got %s want %s", got, want)
		}
	})

	t.Run("rejects invalid", func(t *testing.T) {
		if _, err := JCS(json.RawMessage(`{"a":`)); err == nil {
			t.Fatal("want error for invalid JSON")
		}
		if _, err := JCS(make(chan int)); err == nil {
			t.Fatal("want error for unmarshalable value")
		}
	})

	t.Run("sha256", func(t *testing.T) {
		const empty = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
		if got := hex.EncodeToString(SHA256(nil)); got != empty {
			t.Fatalf("got %s", got)
		}
	})
}
