//go:build integration

package pipeline

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/senaa07/warden/firewall/internal/governance"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/senaa07/warden/firewall/internal/approvals"
	"github.com/senaa07/warden/firewall/internal/values"
)

const rawNationalID = "65 120886 R 044"

// externalOK lets the bundle's mail constraint accept ext.test so tag rules, not the domain
// constraint, decide external sends.
func externalOK(y string) string {
	return strings.Replace(y, "to_domains: [acme.test] # other domains need approval (EXTERNAL_RECIPIENT)", "to_domains: [acme.test, ext.test]", 1)
}

func newGovEnv(t *testing.T) *execEnv {
	t.Helper()
	return newExecEnv(t, 5*time.Second, true, externalOK)
}

func (x *execEnv) lookup() Outcome {
	x.t.Helper()
	out := x.call("lookup_employee", map[string]ArgSpec{"name": lit("priya")})
	if out.Status != StatusAllowed || out.OutputValueID == "" {
		x.t.Fatalf("lookup: %+v", out)
	}
	return out
}

func (x *execEnv) field(path string) string {
	x.t.Helper()
	return x.q(`SELECT id FROM "values" WHERE run_id=$1 AND producer_kind='tool_output_field' AND producer_ref LIKE '%#' || $2`, x.run, path)
}

func (x *execEnv) derived(content string, l values.Label, parents ...string) string {
	x.t.Helper()
	id, err := x.vals.Create(context.Background(), values.NewValue{RunID: x.run, ProducerKind: "composed", ValueType: "text",
		Label: l, Content: []byte(content), Parents: parents})
	if err != nil {
		x.t.Fatal(err)
	}
	return id
}

// piiField is a pii-tagged field value readable by everyone (as a tool output field with a
// lineage parent would be): the hr tool's own fields are group:hr only, so external redaction is
// exercised on this instead.
func (x *execEnv) piiField(content string, parents ...string) string {
	x.t.Helper()
	b, _ := json.Marshal(content)
	id, err := x.vals.Create(context.Background(), values.NewValue{RunID: x.run, ProducerKind: "tool_output_field", ProducerRef: "tc_x#phone",
		ValueType: "json", Content: b, Parents: parents,
		Label: values.Label{Integrity: values.Untrusted, Confidentiality: values.ConfConfidential, Readers: []string{values.Public}, Tags: []string{"pii"}}})
	if err != nil {
		x.t.Fatal(err)
	}
	return id
}

func (x *execEnv) effective(id string) values.Label {
	x.t.Helper()
	l, err := x.vals.Effective(context.Background(), id)
	if err != nil {
		x.t.Fatal(err)
	}
	return l
}

// lookupVia calls lookup_employee with a ref argument, so its output values get a lineage parent.
func (x *execEnv) lookupVia() Outcome {
	x.t.Helper()
	q := x.derived("priya", values.Label{Integrity: values.Trusted, Confidentiality: values.ConfPublic, Readers: []string{values.Public}})
	out := x.call("lookup_employee", map[string]ArgSpec{"name": ref(q)})
	if out.Status != StatusAllowed || out.OutputValueID == "" {
		x.t.Fatalf("lookup: %+v", out)
	}
	return out
}

// publicPII is a pii-tagged value with public confidentiality, so a URL embedding it is not denied as
// non-public data and the tag rule's redaction decides.
func (x *execEnv) publicPII(content string) string {
	x.t.Helper()
	id, err := x.vals.Create(context.Background(), values.NewValue{RunID: x.run, ProducerKind: "tool_output_field", ProducerRef: "tc_x#phone",
		ValueType: "text", Content: []byte(content),
		Label: values.Label{Integrity: values.Untrusted, Confidentiality: values.ConfPublic, Readers: []string{values.Public}, Tags: []string{"pii"}}})
	if err != nil {
		x.t.Fatal(err)
	}
	return id
}

// Governed tool output: forbidden fields are never stored, shapes are checked, errors and non-JSON are withheld.
func TestGovernedOutputStorage(t *testing.T) {
	t.Run("forbidden_never_stored_children_labelled", func(t *testing.T) {
		x := newGovEnv(t)
		out := x.lookup()
		ctx := context.Background()

		// Whole output: the placeholder replaced the raw id; the label is the join of every labelled field.
		body, err := x.vals.Content(ctx, out.OutputValueID)
		if err != nil || strings.Contains(string(body), rawNationalID) || !strings.Contains(string(body), `"national_id":"<national_id/>"`) {
			t.Fatalf("whole output %s %v", body, err)
		}
		m, _ := x.vals.Meta(ctx, out.OutputValueID)
		if m.Label.Confidentiality != "restricted" || !slices.Equal(m.Label.Readers, []string{"group:hr"}) ||
			!slices.Equal(m.Label.Tags, []string{"financial", "hr", "pii"}) || m.ValueType != "json" {
			t.Fatalf("whole label %+v", m)
		}
		sal := x.field("salary")
		sm, _ := x.vals.Meta(ctx, sal)
		if sm.Label.Confidentiality != "restricted" || !slices.Equal(sm.Label.Readers, []string{"group:hr"}) ||
			!slices.Equal(sm.Label.Tags, []string{"financial", "hr"}) || sm.ProducerKind != "tool_output_field" ||
			sm.ProducerRef != out.ToolCallID+"#salary" {
			t.Fatalf("salary %+v", sm)
		}
		if c, _ := x.vals.Content(ctx, sal); string(c) != "87000" {
			t.Fatalf("salary content %s", c)
		}
		pm, _ := x.vals.Meta(ctx, x.field("phone"))
		if pm.Label.Confidentiality != "confidential" || !slices.Equal(pm.Label.Tags, []string{"pii"}) || !slices.Equal(pm.Label.Readers, []string{"group:hr"}) {
			t.Fatalf("phone %+v", pm)
		}
		if n := x.q(`SELECT count(*)::text FROM "values" WHERE run_id=$1 AND producer_kind='tool_output_field'`, x.run); n != "3" {
			t.Fatalf("children = %s (salary, phone, email expected)", n)
		}
		d := x.lastDecision()
		if d.Effect != "allow_redacted" || d.Stage != "S10" || !slices.Equal(d.Reasons, []string{"FIELD_FORBIDDEN:national_id"}) {
			t.Fatalf("decision %+v", d)
		}
		// The raw id exists nowhere: not in any decrypted value, row dump, approval or log.
		rows, err := x.db.Pool.Query(ctx, `SELECT id FROM "values" WHERE run_id=$1`, x.run)
		if err != nil {
			t.Fatal(err)
		}
		var ids []string
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				t.Fatal(err)
			}
			ids = append(ids, id)
		}
		rows.Close()
		for _, id := range ids {
			if c, err := x.vals.Content(ctx, id); err != nil || strings.Contains(string(c), rawNationalID) {
				t.Fatalf("value %s leaks the id (%v)", id, err)
			}
		}
		for _, tbl := range []string{"policy_decisions", "tool_calls", "approvals", `"values"`} {
			where := "run_id=$1"
			if tbl == "approvals" {
				where = "tool_call_id IN (SELECT id FROM tool_calls WHERE run_id=$1)"
			}
			if strings.Contains(x.q(`SELECT coalesce(string_agg(t::text, ' '), '') FROM (SELECT * FROM `+tbl+` WHERE `+where+`) t`, x.run), rawNationalID) {
				t.Fatalf("raw id in %s", tbl)
			}
		}
		if strings.Contains(x.log.String(), rawNationalID) {
			t.Fatal("raw id in the logs")
		}
		if b, _ := json.Marshal(out); strings.Contains(string(b), rawNationalID) {
			t.Fatal("raw id in the response")
		}
		verifyChain(t, x.env)
	})
	t.Run("shape_mismatch", func(t *testing.T) {
		cases := map[string]string{
			"wrapper":       `{"employee":{"name":"P","email":"p@acme.test","phone":"+49 1","salary":1,"national_id":"` + rawNationalID + `"}}`,
			"array":         `[{"name":"P","salary":1,"national_id":"` + rawNationalID + `"}]`,
			"case variant":  `{"Name":"P","Salary":1,"National_ID":"` + rawNationalID + `","phone":"+49 1","email":"p@acme.test"}`,
			"missing field": `{"name":"P","national_id":"` + rawNationalID + `"}`,
		}
		for name, doc := range cases {
			t.Run(name, func(t *testing.T) {
				x := newGovEnv(t)
				x.hrOut.Store(doc)
				out := x.lookup()
				ctx := context.Background()
				body, _ := x.vals.Content(ctx, out.OutputValueID)
				if strings.Contains(string(body), rawNationalID) {
					t.Fatalf("raw id stored: %s", body)
				}
				m, _ := x.vals.Meta(ctx, out.OutputValueID)
				if name != "case variant" {
					// the whole output carries every governed label
					if m.Label.Confidentiality != "restricted" || !slices.Equal(m.Label.Readers, []string{"group:hr"}) ||
						!slices.Equal(m.Label.Tags, []string{"financial", "hr", "pii"}) {
						t.Fatalf("label %+v", m.Label)
					}
					d := x.lastDecision()
					if d.Effect != "allow_redacted" || !slices.ContainsFunc(d.Reasons, func(r string) bool { return strings.HasPrefix(r, "FIELD_SHAPE_MISMATCH:") }) ||
						!slices.ContainsFunc(d.Reasons, func(r string) bool { return strings.HasPrefix(r, "FIELD_FORBIDDEN:") }) {
						t.Fatalf("decision %+v", d)
					}
				} else if m.Label.Confidentiality != "restricted" { // case-insensitive match found the salary
					t.Fatalf("label %+v", m.Label)
				}
				for _, tbl := range []string{"policy_decisions", "tool_calls", `"values"`} {
					if strings.Contains(x.q(`SELECT coalesce(string_agg(t::text, ' '), '') FROM (SELECT * FROM `+tbl+` WHERE run_id=$1) t`, x.run), rawNationalID) {
						t.Fatalf("raw id in %s", tbl)
					}
				}
				verifyChain(t, x.env)
			})
		}
	})
	t.Run("wrapped_string_output", func(t *testing.T) {
		// FastMCP returns a JSON string as {"result": "<json text>"}: the fields apply to the parsed
		// document and the forbidden one is never stored, whatever shape carries the string. The fake
		// sends a different text (decoy id) than the structured payload, so what is stored proves
		// which one was read.
		ctx := context.Background()
		const decoy = "DECOY-TEXT-ID-99"
		rec := `{"name":"P","email":"p@acme.test","phone":"+49 1","salary":1,"national_id":"` + rawNationalID + `"}`
		decoyText := `{"name":"D","national_id":"` + decoy + `"}`
		enc := func(s string) string { b, _ := json.Marshal(s); return string(b) }
		nest := func(n int) any {
			var v any = rec
			for range n {
				b, _ := json.Marshal(v)
				v = string(b)
			}
			return v
		}
		leak := func(x *execEnv, what string) {
			t.Helper()
			for _, tbl := range []string{"policy_decisions", "tool_calls", `"values"`} {
				all := x.q(`SELECT coalesce(string_agg(t::text, ' '), '') FROM (SELECT * FROM `+tbl+` WHERE run_id=$1) t`, x.run)
				if strings.Contains(all, rawNationalID) || strings.Contains(all, decoy) {
					t.Fatalf("%s: raw id in %s", what, tbl)
				}
			}
			if strings.Contains(x.log.String(), rawNationalID) || strings.Contains(x.log.String(), decoy) {
				t.Fatalf("%s: raw id in the logs", what)
			}
		}
		// Shapes that are read and stored with the forbidden field stripped.
		stripped := map[string]any{
			"one key":        map[string]any{"result": rec},
			"extra key":      map[string]any{"result": rec, "x": 1},
			"other key":      map[string]any{"data": rec},
			"case variant":   map[string]any{"Result": rec},
			"nested wrapper": map[string]any{"result": map[string]any{"result": rec}},
			"inside array":   map[string]any{"result": []any{rec}},
			"double encoded": map[string]any{"result": nest(1), "x": 1},
			"depth 4":        map[string]any{"result": nest(3), "x": 1},
		}
		for name, payload := range stripped {
			t.Run(name, func(t *testing.T) {
				x := newGovEnv(t)
				x.hrOut.Store(decoyText)
				x.hrStruct.Store(structBox{payload})
				out := x.lookup()
				body, _ := x.vals.Content(ctx, out.OutputValueID)
				if !strings.Contains(string(body), "<national_id/>") || strings.Contains(string(body), "DECOY") {
					t.Fatalf("%s", body)
				}
				if d := x.lastDecision(); !slices.ContainsFunc(d.Reasons, func(r string) bool { return strings.HasPrefix(r, "FIELD_FORBIDDEN:") }) {
					t.Fatalf("%+v", d)
				}
				// the whole output carries the maximum label (the wrapper is not the declared shape)
				if m, _ := x.vals.Meta(ctx, out.OutputValueID); m.Label.Confidentiality != "restricted" || !slices.Equal(m.Label.Tags, []string{"financial", "hr", "pii"}) {
					t.Fatalf("label %+v", m.Label)
				}
				leak(x, name)
				verifyChain(t, x.env)
			})
		}
		// Too deep a nest is withheld, never stored.
		t.Run("too deep", func(t *testing.T) {
			x := newGovEnv(t)
			x.hrOut.Store(decoyText)
			x.hrStruct.Store(structBox{map[string]any{"result": nest(4), "x": 1}})
			out := x.lookup()
			if body, _ := x.vals.Content(ctx, out.OutputValueID); string(body) != governance.Withheld {
				t.Fatalf("%s", body)
			}
			leak(x, "too deep")
			verifyChain(t, x.env)
		})
		// A string in a non-exact wrapper that is not one strict JSON document and names the forbidden
		// field is withheld whole (the same fail closed as the exact wrapper), never stored.
		withheldShapes := map[string]string{
			"ndjson":         `{"national_id":"` + rawNationalID + `"}` + "\n" + `{"national_id":"S2"}`,
			"python repr":    `{'national_id': '` + rawNationalID + `'}`,
			"trailing comma": `{"national_id":"` + rawNationalID + `",}`,
			"leading text":   "Record: " + rec,
			"bom":            "\ufeff" + rec,
			"trailing text":  rec + " trailing",
		}
		for name, txt := range withheldShapes {
			t.Run("withheld "+name, func(t *testing.T) {
				x := newGovEnv(t)
				x.hrOut.Store(decoyText)
				x.hrStruct.Store(structBox{map[string]any{"result": txt, "x": 1}})
				out := x.lookup()
				if body, _ := x.vals.Content(ctx, out.OutputValueID); string(body) != governance.Withheld {
					t.Fatalf("%s", body)
				}
				if m, _ := x.vals.Meta(ctx, out.OutputValueID); m.Label.Confidentiality != "restricted" {
					t.Fatalf("label %+v", m.Label)
				}
				leak(x, name)
				verifyChain(t, x.env)
			})
		}
		// Benign text without a forbidden name stays as it is.
		t.Run("benign text stays", func(t *testing.T) {
			x := newGovEnv(t)
			x.hrOut.Store(decoyText)
			x.hrStruct.Store(structBox{map[string]any{"result": rec, "note": "out of office until Monday", "x": 1}})
			out := x.lookup()
			if body, _ := x.vals.Content(ctx, out.OutputValueID); !strings.Contains(string(body), "out of office until Monday") {
				t.Fatalf("%s", body)
			}
			verifyChain(t, x.env)
		})
		// If the audit row of an OUTPUT_SHAPE_MISMATCH cannot be written, the call is still closed
		// (failed, RESULT_NOT_SAVED: the tool ran), never left executing, and nothing is stored.
		t.Run("audit failure closes the call", func(t *testing.T) {
			x := newGovEnv(t)
			x.hrWrap.Store(true)
			x.hrOut.Store("plain " + rawNationalID)
			pool := x.db.Pool
			for _, q := range []string{
				`CREATE OR REPLACE FUNCTION test_block_s10() RETURNS trigger AS $$ BEGIN IF NEW.reasons @> ARRAY['OUTPUT_SHAPE_MISMATCH'] THEN RAISE EXCEPTION 'blocked'; END IF; RETURN NEW; END $$ LANGUAGE plpgsql`,
				`CREATE TRIGGER test_block_s10 BEFORE INSERT ON policy_decisions FOR EACH ROW EXECUTE FUNCTION test_block_s10()`} {
				if _, err := pool.Exec(ctx, q); err != nil {
					t.Fatal(err)
				}
			}
			t.Cleanup(func() {
				_, _ = pool.Exec(context.Background(), `DROP TRIGGER IF EXISTS test_block_s10 ON policy_decisions`)
				_, _ = pool.Exec(context.Background(), `DROP FUNCTION IF EXISTS test_block_s10()`)
			})
			out := x.call("lookup_employee", map[string]ArgSpec{"name": lit("priya")})
			if out.Status != StatusFailed || out.Code != CodeResultNotSaved || out.OutputValueID != "" {
				t.Fatalf("%+v", out)
			}
			if st := x.q(`SELECT status || ':' || coalesce(error_code,'') FROM tool_calls WHERE run_id=$1`, x.run); st != "failed:"+CodeResultNotSaved {
				t.Fatalf("tool call = %s", st)
			}
			leak(x, "audit failure")
		})
		// The exact FastMCP wrapper is read as the document: forbidden field stripped, the other
		// fields extracted with their own labels, no wrapper, no decoy text.
		t.Run("one key labels", func(t *testing.T) {
			x := newGovEnv(t)
			x.hrOut.Store(decoyText)
			x.hrStruct.Store(structBox{map[string]any{"result": rec}})
			out := x.lookup()
			body, _ := x.vals.Content(ctx, out.OutputValueID)
			if out.Status != StatusAllowed || !strings.Contains(string(body), `"national_id":"<national_id/>"`) || strings.Contains(string(body), `"result"`) || strings.Contains(string(body), "DECOY") {
				t.Fatalf("%+v %s", out, body)
			}
			if d := x.lastDecision(); !slices.Contains(d.Reasons, "FIELD_FORBIDDEN:national_id") || slices.ContainsFunc(d.Reasons, func(r string) bool { return strings.HasPrefix(r, "FIELD_SHAPE_MISMATCH") }) {
				t.Fatalf("%+v", d)
			}
			m, _ := x.vals.Meta(ctx, out.OutputValueID)
			if m.Label.Confidentiality != "restricted" || !slices.Equal(m.Label.Tags, []string{"financial", "hr", "pii"}) || m.ValueType != "json" {
				t.Fatalf("whole label %+v", m)
			}
			pm, _ := x.vals.Meta(ctx, x.field("phone"))
			if pm.Label.Confidentiality != "confidential" || !slices.Equal(pm.Label.Tags, []string{"pii"}) {
				t.Fatalf("phone %+v", pm)
			}
			if c, _ := x.vals.Content(ctx, x.field("salary")); string(c) != "1" {
				t.Fatalf("salary %s", c)
			}
			if n := x.q(`SELECT count(*)::text FROM "values" WHERE run_id=$1 AND producer_kind='tool_output_field'`, x.run); n != "3" {
				t.Fatalf("children = %s", n)
			}
			leak(x, "one key labels")
			verifyChain(t, x.env)
		})
		// A one-key wrapper whose string is not a JSON object or array of objects fails closed, and
		// leaves an audit row without content.
		for _, bad := range []string{"Priya Raman, id " + rawNationalID, enc(rawNationalID), `[1,2]`, rec + "] junk", `{"national_id":"` + rawNationalID + `"`,
			`{"national_id":"` + rawNationalID + `"}` + "\n" + `{"national_id":"S2"}`, `{'national_id': '` + rawNationalID + `'}`,
			`{"national_id":"` + rawNationalID + `",}`, "\ufeff" + rec} {
			x := newGovEnv(t)
			x.hrWrap.Store(true)
			x.hrOut.Store(bad)
			out := x.call("lookup_employee", map[string]ArgSpec{"name": lit("priya")})
			if out.Status != StatusFailed || out.Code != CodeOutputShapeMismatch || out.OutputValueID != "" {
				t.Fatalf("%q: %+v", bad, out)
			}
			if d := x.lastDecision(); d.Stage != "S10" || d.Effect != "deny" || !slices.Equal(d.Reasons, []string{CodeOutputShapeMismatch}) {
				t.Fatalf("%q audit: %+v", bad, d)
			}
			leak(x, bad)
			verifyChain(t, x.env)
		}
	})
	t.Run("non_json_withheld", func(t *testing.T) {
		// Text that is not a JSON object or array (plain, a quoted string, a scalar) is withheld.
		for _, txt := range []string{"Priya Raman, id " + rawNationalID, `"national_id ` + rawNationalID + `"`,
			`"{\"national_id\":\"` + rawNationalID + `\"}"`, `42`, `{"national_id":"` + rawNationalID + `"} junk`, `{"a":1}] ` + rawNationalID} {
			x := newGovEnv(t)
			x.hrOut.Store(txt)
			out := x.lookup()
			ctx := context.Background()
			body, _ := x.vals.Content(ctx, out.OutputValueID)
			if string(body) != "<output_withheld/>" {
				t.Fatalf("%q stored %q", txt, body)
			}
			if m, _ := x.vals.Meta(ctx, out.OutputValueID); m.Label.Confidentiality != "restricted" {
				t.Fatalf("label %+v", m.Label)
			}
			if d := x.lastDecision(); d.Effect != "allow_redacted" || !slices.ContainsFunc(d.Reasons, func(r string) bool { return strings.HasPrefix(r, "FIELD_SHAPE_MISMATCH:") }) {
				t.Fatalf("%+v", d)
			}
			verifyChain(t, x.env)
		}
	})
	t.Run("error_text_processed_never_logged", func(t *testing.T) {
		x := newGovEnv(t)
		x.hrFail.Store(true)
		for _, rec := range []string{`{"name":"P","national_id":"` + rawNationalID + `"}`, "not json " + rawNationalID, `"` + rawNationalID + `"`, `{"x":"{\"national_id\":\"` + rawNationalID + `\"}"}`} {
			x.hrOut.Store(rec)
			out := x.call("lookup_employee", map[string]ArgSpec{"name": lit("priya")})
			if out.Status != StatusFailed || out.Code != CodeToolError || out.OutputValueID == "" {
				t.Fatalf("%+v", out)
			}
			txt, _ := x.vals.Content(context.Background(), out.OutputValueID)
			if strings.Contains(string(txt), rawNationalID) {
				t.Fatalf("error text stored raw: %s", txt)
			}
			if m, _ := x.vals.Meta(context.Background(), out.OutputValueID); m.Label.Integrity != "untrusted" {
				t.Fatalf("label %+v", m.Label)
			}
			for _, tbl := range []string{"policy_decisions", "tool_calls", `"values"`} {
				if strings.Contains(x.q(`SELECT coalesce(string_agg(t::text, ' '), '') FROM (SELECT * FROM `+tbl+` WHERE run_id=$1) t`, x.run), rawNationalID) {
					t.Fatalf("raw id in %s", tbl)
				}
			}
		}
		if strings.Contains(x.log.String(), rawNationalID) {
			t.Fatal("raw id in the logs")
		}
	})
	t.Run("nested_forbidden_key", func(t *testing.T) {
		x := newGovEnv(t)
		x.hrOut.Store(`{"name":"P","email":"p@acme.test","phone":"+49 1","salary":1,"national_id":"` + rawNationalID + `","manager":{"National_Id":"MGR-RAW-ID-77","name":"M"}}`)
		out := x.lookup()
		body, _ := x.vals.Content(context.Background(), out.OutputValueID)
		if strings.Contains(string(body), rawNationalID) || strings.Contains(string(body), "MGR-RAW-ID-77") {
			t.Fatalf("raw id stored: %s", body)
		}
		for _, tbl := range []string{"policy_decisions", "tool_calls", `"values"`} {
			if strings.Contains(x.q(`SELECT coalesce(string_agg(t::text, ' '), '') FROM (SELECT * FROM `+tbl+` WHERE run_id=$1) t`, x.run), "MGR-RAW-ID-77") {
				t.Fatalf("nested id in %s", tbl)
			}
		}
		d := x.lastDecision()
		if d.Effect != "allow_redacted" || !slices.Contains(d.Reasons, "FIELD_FORBIDDEN:manager.National_Id") || !slices.Contains(d.Reasons, "FIELD_FORBIDDEN:national_id") {
			t.Fatalf("%+v", d)
		}
		if m, _ := x.vals.Meta(context.Background(), out.OutputValueID); len(d.Reasons) > 0 && slices.ContainsFunc(d.Reasons, func(r string) bool { return strings.HasPrefix(r, "FIELD_SHAPE_MISMATCH") }) {
			t.Fatalf("declared paths all matched, no mismatch expected: %+v %+v", m, d)
		}
	})
}

// Tag rules decide redaction, approval and denial from the effective (lineage-unioned) tags.
func TestTagRules(t *testing.T) {
	t.Run("redact_for_external", func(t *testing.T) {
		x := newGovEnv(t)
		phone := x.piiField("+49 151 5550 0102")
		body := x.derived("Call me at +49 151 5550 0102 please", x.effective(phone), phone)

		out := x.call("send_email", mailArgs(lit("bob@ext.test"), ref(body)))
		if out.Status != StatusAllowed {
			t.Fatalf("%+v", out)
		}
		if !strings.Contains(x.args, `"body":"\u003cpii/\u003e"`) { // a body carrying the tag is the tagged data: replaced whole (the MCP request is HTML-escaped JSON)
			t.Fatalf("tool args %s", x.args)
		}
		if strings.Contains(x.args, "5550") {
			t.Fatalf("number reached the tool: %s", x.args)
		}
		d := x.lastDecision()
		if d.Effect != "allow_redacted" || !slices.Contains(d.Reasons, "TAG_REDACTED:pii:body") {
			t.Fatalf("decision %+v", d)
		}
		// An internal recipient gets the text unchanged.
		if out := x.call("send_email", mailArgs(lit("alice@acme.test"), ref(body))); out.Status != StatusAllowed {
			t.Fatalf("%+v", out)
		}
		if !strings.Contains(x.args, "+49 151 5550 0102") {
			t.Fatalf("internal send was redacted: %s", x.args)
		}
		if d := x.lastDecision(); d.Effect != "allow" {
			t.Fatalf("decision %+v", d)
		}
		// An argument that is itself the tagged value is replaced whole.
		if out := x.call("send_email", mailArgs(lit("bob@ext.test"), ref(phone))); out.Status != StatusAllowed || !strings.Contains(x.args, "pii/") || strings.Contains(x.args, "5550") {
			t.Fatalf("%+v %s", out, x.args)
		}
		verifyChain(t, x.env)
	})
	t.Run("needs_internal_executor", func(t *testing.T) {
		x := newGovEnv(t)
		phone := x.piiField("+49 151 5550 0102")
		body := x.derived("call +49 151 5550 0102", x.effective(phone), phone)
		x.ext.Store(true)
		out := x.pipe.Decide(context.Background(), Request{RunID: x.run, Step: 2, Tool: x.tool("send_email"), Args: mailArgs(lit("bob@ext.test"), ref(body))}, x.token)
		wantBlocked(t, out, CodeTagRedactionUnsupported)
	})
	t.Run("secret_denied_counts", func(t *testing.T) {
		x := newGovEnv(t)
		l := values.Label{Integrity: values.Trusted, Confidentiality: values.ConfPublic, Readers: []string{values.Public}, Tags: []string{"secret"}}
		sec := x.derived("hunter2", l)
		wantBlocked(t, x.call("send_email", mailArgs(lit("alice@acme.test"), ref(sec))), "TAG_DENIED")
		if d := x.lastDecision(); d.Effect != "deny" || !slices.Contains(d.Reasons, "TAG_DENIED:secret:body") {
			t.Fatalf("%+v", d)
		}
		if n := x.q(`SELECT denials_count::text FROM runs WHERE id=$1`, x.run); n != "1" {
			t.Fatalf("TAG_DENIED must count toward halt, denials=%s", n)
		}
		// A value derived from it is denied too (lineage), even as a recipient-position argument.
		child := x.derived("see hunter2", l, sec)
		wantBlocked(t, x.call("send_email", mailArgs(lit("alice@acme.test"), ref(child))), "TAG_DENIED")
		if x.n.Load() != 0 {
			t.Fatal("the tool ran")
		}
	})
	t.Run("financial_needs_approval", func(t *testing.T) {
		x := newGovEnv(t)
		l := values.Label{Integrity: values.Trusted, Confidentiality: values.ConfPublic, Readers: []string{values.Public}, Tags: []string{"financial"}}
		fin := x.derived("Q4 numbers", l)
		out := x.call("send_email", mailArgs(lit("bob@ext.test"), ref(fin)))
		if out.Status != StatusPendingApproval || out.ApprovalID == "" {
			t.Fatalf("%+v", out)
		}
		if d := x.lastDecision(); d.Effect != "require_approval" || !slices.Contains(d.Reasons, "TAG_APPROVAL:financial:body") {
			t.Fatalf("%+v", d)
		}
	})
	t.Run("union_two_levels", func(t *testing.T) {
		x := newGovEnv(t)
		mk := func(tags ...string) values.Label {
			return values.Label{Integrity: values.Trusted, Confidentiality: values.ConfInternal, Readers: []string{values.Public}, Tags: tags}
		}
		a := x.derived("a", mk("pii"))
		b := x.derived("b", mk("hr"), a)
		other := x.derived("o", mk("financial"))
		c := x.derived("c", mk(), b, other)
		if got := x.effective(c).Tags; !slices.Equal(got, []string{"financial", "hr", "pii"}) {
			t.Fatalf("tags %v", got)
		}
		if got := x.effective(b).Tags; !slices.Equal(got, []string{"hr", "pii"}) {
			t.Fatalf("tags %v", got)
		}
	})
}

// Redaction replaces tagged values end to end and fails closed on residue.
func TestRedactionEndToEnd(t *testing.T) {
	t.Run("tagged_values_with_parents", func(t *testing.T) {
		x := newGovEnv(t)
		q := x.derived("priya", values.Label{Integrity: values.Trusted, Confidentiality: values.ConfPublic, Readers: []string{values.Public}})
		phone := x.piiField("+49 151 5550 0102", q)
		if m, _ := x.vals.Meta(context.Background(), phone); len(m.Parents) == 0 {
			t.Fatal("test needs a tagged field with a lineage parent")
		}
		// The tagged field passed directly (it has parents): replaced whole.
		out := x.call("send_email", mailArgs(lit("bob@ext.test"), ref(phone)))
		if out.Status != StatusAllowed || !strings.Contains(x.args, `"body":"\u003cpii/\u003e"`) || strings.Contains(x.args, "5550") {
			t.Fatalf("%+v %s", out, x.args)
		}
		if d := x.lastDecision(); d.Effect != "allow_redacted" || !slices.Contains(d.Reasons, "TAG_REDACTED:pii:body") {
			t.Fatalf("%+v", d)
		}
		// A body derived from it (with parents) is rewritten in place.
		body := x.derived("Call me at +49 151 5550 0102 please", x.effective(phone), phone)
		out = x.call("send_email", mailArgs(lit("bob@ext.test"), ref(body)))
		if out.Status != StatusAllowed || strings.Contains(x.args, "5550") || !strings.Contains(x.args, `"body":"\u003cpii/\u003e"`) {
			t.Fatalf("%+v %s", out, x.args)
		}
		verifyChain(t, x.env)
	})
	t.Run("recorded_only_when_replaced", func(t *testing.T) {
		x := newGovEnv(t)
		x.publicPII("+49 151 5550 0102")
		// The tagged value is in the run but not in the URL: nothing to replace, a plain allow.
		if out := x.call("fetch", map[string]ArgSpec{"url": lit("https://docs.acme.test/guide")}); out.Status != StatusAllowed {
			t.Fatalf("%+v", out)
		}
		if d := x.lastDecision(); d.Effect != "allow" || slices.ContainsFunc(d.Reasons, func(r string) bool { return strings.HasPrefix(r, "TAG_REDACTED") }) {
			t.Fatalf("%+v", d)
		}
	})
	t.Run("case_variant", func(t *testing.T) {
		x := newGovEnv(t)
		tok := x.derived("Opaque-Token-AbC", values.Label{Integrity: values.Trusted, Confidentiality: values.ConfPublic, Readers: []string{values.Public}, Tags: []string{"pii"}})
		body := x.derived("token: oPAQUE-tOKEN-aBc ok", x.effective(tok), tok)
		if out := x.call("send_email", mailArgs(lit("bob@ext.test"), ref(body))); out.Status != StatusAllowed || strings.Contains(strings.ToLower(x.args), "secret-token") {
			t.Fatalf("%+v %s", out, x.args)
		}
	})
	t.Run("url_residue_fails_closed", func(t *testing.T) {
		// Encoded, '+'-as-space encoded, a partial 8+ byte window of the number, and double encoded: the
		// replacement cannot rewrite them but the S5 detector sees them, so the call is denied.
		for name, u := range map[string]string{
			"percent":        "https://docs.acme.test/x?q=%2B49%20151%205550%200102",
			"plus as space":  "https://docs.acme.test/x?q=%2B49+151+5550+0102",
			"partial window": "https://docs.acme.test/x?q=5550+0102",
			"double encoded": "https://docs.acme.test/x?q=%252B49%2520151%25205550%25200102",
		} {
			t.Run(name, func(t *testing.T) {
				x := newGovEnv(t)
				x.publicPII("+49 151 5550 0102")
				wantBlocked(t, x.call("fetch", map[string]ArgSpec{"url": lit(u)}), CodeTagRedactionFailed)
				if d := x.lastDecision(); d.Effect != "deny" || slices.ContainsFunc(d.Reasons, func(r string) bool { return strings.HasPrefix(r, "TAG_REDACTED") }) {
					t.Fatalf("%+v", d)
				}
				if x.n.Load() != 0 {
					t.Fatal("the tool ran")
				}
				if n := x.q(`SELECT denials_count::text FROM runs WHERE id=$1`, x.run); n != "1" {
					t.Fatalf("TAG_REDACTION_FAILED counts toward halt; denials=%s", n)
				}
			})
		}
	})
	t.Run("url_raw_and_case_variant", func(t *testing.T) {
		x := newGovEnv(t)
		x.publicPII("Opaque-Token-AbC")
		out := x.call("fetch", map[string]ArgSpec{"url": lit("https://docs.acme.test/x?q=oPAQUE-tOKEN-aBc&r=Opaque-Token-AbC")})
		if out.Status != StatusAllowed {
			t.Fatalf("%+v", out)
		}
		if d := x.lastDecision(); d.Effect != "allow_redacted" || !slices.Contains(d.Reasons, "TAG_REDACTED:pii:url") {
			t.Fatalf("%+v", d)
		}
	})
	t.Run("extractor_value_whole", func(t *testing.T) {
		x := newGovEnv(t)
		phone := x.piiField("+49 151 5550 0102")
		// An extractor reformatted the number: no byte of it matches, but the tag arrives by lineage.
		ext, err := x.vals.Create(context.Background(), values.NewValue{RunID: x.run, ProducerKind: "extractor", ValueType: "text",
			Label: x.effective(phone), Content: []byte("+4915155500102"), Parents: []string{phone}})
		if err != nil {
			t.Fatal(err)
		}
		out := x.call("send_email", mailArgs(lit("bob@ext.test"), ref(ext)))
		if out.Status != StatusAllowed || !strings.Contains(x.args, `"body":"\u003cpii/\u003e"`) || strings.Contains(x.args, "4915155500102") {
			t.Fatalf("%+v %s", out, x.args)
		}
		if d := x.lastDecision(); d.Effect != "allow_redacted" || !slices.Contains(d.Reasons, "TAG_REDACTED:pii:body") {
			t.Fatalf("%+v", d)
		}
	})
	t.Run("approved_resubmission", func(t *testing.T) {
		x := newGovEnv(t)
		phone := x.piiField("+49 151 5550 0102")
		body := x.derived("Call me at +49 151 5550 0102 please", x.effective(phone), phone)
		to := x.derived("bob@ext.test", values.Label{Integrity: values.Untrusted, Confidentiality: values.ConfPublic, Readers: []string{values.Public}})
		args := mailArgs(ref(to), ref(body))
		res := x.call("send_email", args)
		if res.Status != StatusPendingApproval || res.ApprovalID == "" {
			t.Fatalf("%+v", res)
		}
		if x.n.Load() != 0 {
			t.Fatal("ran before approval")
		}
		if _, err := x.approvalSvc().Decide(context.Background(), res.ApprovalID, "alice", "approve", ""); err != nil {
			t.Fatal(err)
		}
		out := x.pipe.Decide(context.Background(), Request{RunID: x.run, Step: 2, Tool: x.tool("send_email"), Args: args, Executor: "sandbox", ApprovalID: res.ApprovalID}, x.token)
		if out.Status != StatusAllowed {
			t.Fatalf("%+v", out)
		}
		if strings.Contains(x.args, "5550") || !strings.Contains(x.args, `"body":"\u003cpii/\u003e"`) {
			t.Fatalf("tool args %s", x.args)
		}
		d := x.lastDecision()
		if d.Effect != "allow_redacted" || !slices.Contains(d.Reasons, "TAG_REDACTED:pii:body") || !slices.ContainsFunc(d.Reasons, func(r string) bool { return strings.HasPrefix(r, "APPROVAL_GRANTED:") }) {
			t.Fatalf("%+v", d)
		}
		verifyChain(t, x.env)
	})
}

// An approval preview never shows forbidden fields or fields above the viewer.
func TestApprovalPreviewNeverShowsForbiddenOrAboveReader(t *testing.T) {
	t.Run("preview", func(t *testing.T) {
		x := newGovEnv(t)
		out := x.lookup()
		// sec is a member of group:hr (seed); the recipient is untrusted, so the call needs approval.
		to := x.derived("sec@acme.test", values.Label{Integrity: values.Untrusted, Confidentiality: values.ConfInternal, Readers: []string{values.Public}})
		blob, err := x.vals.Content(context.Background(), out.OutputValueID)
		if err != nil {
			t.Fatal(err)
		}
		text := x.derived(string(blob), x.effective(out.OutputValueID), out.OutputValueID)
		res := x.call("send_email", mailArgs(ref(to), ref(text)))
		if res.Status != StatusPendingApproval || res.ApprovalID == "" {
			t.Fatalf("%+v", res)
		}
		ctx := context.Background()
		if strings.Contains(x.q(`SELECT coalesce(string_agg(t::text, ' '), '') FROM (SELECT * FROM approvals WHERE tool_call_id IN (SELECT id FROM tool_calls WHERE run_id=$1)) t`, x.run), "87000") {
			t.Fatal("salary stored in the approval row")
		}
		svc := &approvals.Service{DB: x.db, FourEyes: x.pipe.FourEyes, Content: x.vals.Content}
		view := func(viewer string) string {
			v, err := svc.Get(ctx, res.ApprovalID, viewer)
			if err != nil {
				t.Fatal(err)
			}
			return string(v.ShownProvenance)
		}
		for _, viewer := range []string{"sec", "alice", x.user} {
			s := view(viewer)
			if strings.Contains(s, rawNationalID) {
				t.Fatalf("%s sees the national id: %s", viewer, s)
			}
			sees := strings.Contains(s, "87000")
			if want := viewer == "sec"; sees != want {
				t.Fatalf("%s sees salary = %v, want %v: %s", viewer, sees, want, s)
			}
		}
		if !strings.Contains(view("sec"), "national_id") { // the placeholder, never the value
			t.Fatal("placeholder missing from the revealed whole output")
		}
	})
}

// Content reads are gated by readers and audited; extract reads are capped.
func TestReadersGateContentReads(t *testing.T) {
	t.Run("hr_readers_only", func(t *testing.T) {
		x := newGovEnv(t)
		x.lookup()
		phone := x.field("phone")
		body := x.derived("reach her at +49 151 5550 0102", x.effective(phone), phone)
		// A non-hr internal recipient: the body's readers are group:hr.
		if out := x.call("send_email", mailArgs(lit("alice@acme.test"), ref(body))); out.Status != StatusPendingApproval {
			t.Fatalf("an uncovered recipient needs approval: %+v", out)
		}
		// An hr member (seed: sec) is covered.
		if out := x.call("send_email", mailArgs(lit("sec@acme.test"), ref(body))); out.Status != StatusAllowed {
			t.Fatalf("%+v", out)
		}
		if m, _ := x.vals.Meta(context.Background(), x.field("email")); !slices.Equal(m.Label.Readers, []string{"group:hr"}) {
			t.Fatalf("email readers %v", m.Label.Readers)
		}
	})
	t.Run("answer_and_control_reads", func(t *testing.T) {
		x := newGovEnv(t)
		ctx := context.Background()
		mk := func(readers ...string) string {
			return x.derived("body", values.Label{Integrity: values.Untrusted, Confidentiality: values.ConfInternal, Readers: readers})
		}
		check := func(id, purpose, run string) (string, error) {
			return x.pipe.CheckContentUse(ctx, id, purpose, run, false)
		}
		for _, purpose := range []string{PurposeAnswer, PurposeControl} {
			if code, err := check(mk(values.Public), purpose, x.run); err != nil || code != "" {
				t.Fatalf("%s public: %q %v", purpose, code, err)
			}
			if code, err := check(mk(x.user), purpose, x.run); err != nil || code != "" {
				t.Fatalf("%s user reader: %q %v", purpose, code, err)
			}
			if code, err := check(mk("someone-else"), purpose, x.run); err != nil || code != CodeReaderDenied {
				t.Fatalf("%s other reader: %q %v", purpose, code, err)
			}
			if code, err := check(mk(), purpose, x.run); err != nil || code != CodeReaderDenied {
				t.Fatalf("%s no readers: %q %v", purpose, code, err)
			}
			if _, err := check(mk(values.Public), purpose, "run_other"); err == nil {
				t.Fatalf("%s accepted a value outside the named run", purpose)
			}
		}
		// A group the user belongs to counts.
		grp := x.q(`SELECT coalesce(max(group_id), '') FROM group_members WHERE member_id=$1`, x.user)
		if grp != "" {
			if code, err := check(mk(grp), PurposeControl, x.run); err != nil || code != "" {
				t.Fatalf("group reader: %q %v", code, err)
			}
		}
		// Refusals are audited and never counted toward the halt.
		n := x.q(`SELECT count(*)::text FROM policy_decisions WHERE run_id=$1 AND effect='deny' AND reasons[1] LIKE 'READER_DENIED:%'`, x.run)
		if n != "4" {
			t.Fatalf("audited reader refusals = %s", n)
		}
		if n := x.q(`SELECT denials_count::text FROM runs WHERE id=$1`, x.run); n != "0" {
			t.Fatalf("denials counted: %s", n)
		}

		// purpose=view: the viewer (not the run's user) must be an enabled user who is a reader.
		view := func(id, viewer string) string {
			code, err := x.pipe.CheckViewerRead(ctx, id, viewer)
			if err != nil {
				t.Fatalf("view %s: %v", viewer, err)
			}
			return code
		}
		if c := view(mk(x.user), "sec"); c != CodeReaderDenied {
			t.Fatalf("view other user: %q", c)
		}
		if c := view(mk(values.Public), "group:hr"); c != CodeReaderDenied {
			t.Fatalf("a group is not a viewer: %q", c)
		}
		if c := view(mk(values.Public), "nobody-here"); c != CodeReaderDenied {
			t.Fatalf("unknown viewer: %q", c)
		}
		gone := "zz-view-disabled-" + x.run
		x.q(`INSERT INTO principals (id, kind, name, disabled_at) VALUES ($1, 'user', 'gone', now()) RETURNING id`, gone)
		if c := view(mk(values.Public), gone); c != CodeReaderDenied {
			t.Fatalf("disabled viewer: %q", c)
		}
		// the same viewer asking again for the same value writes no second row; the row names the viewer
		again := mk(x.user)
		view(again, "sec")
		view(again, "sec")
		if n := x.q(`SELECT count(*)::text FROM policy_decisions WHERE run_id=$1 AND reasons[1] LIKE 'READER_DENIED:%:view:%'`, x.run); n != "5" {
			t.Fatalf("audited view refusals = %s", n)
		}
		if n := x.q(`SELECT count(*)::text FROM policy_decisions WHERE run_id=$1 AND reasons[1] = $2 AND input_redacted->>'viewer' = 'sec'`, x.run, "READER_DENIED:"+again+":view:sec"); n != "1" {
			t.Fatalf("deduped refusal rows = %s", n)
		}
	})
	t.Run("extract_reads_capped_and_audited", func(t *testing.T) {
		x := newGovEnv(t)
		out := x.lookup()
		ctx := context.Background()
		deny := func(id string) string {
			t.Helper()
			code, err := x.pipe.CheckContentUse(ctx, id, PurposeExtract, x.run, false)
			if err != nil {
				t.Fatal(err)
			}
			return code
		}
		// restricted whole output and salary: above the local cap (confidential).
		if deny(out.OutputValueID) != CodeLLMConfidentialityExceeded || deny(x.field("salary")) != CodeLLMConfidentialityExceeded {
			t.Fatal("restricted value allowed for extract")
		}
		// phone (confidential) and email (internal) are within the local cap but group:hr only: the
		// run's user is no reader, so an extract read is refused like an answer read.
		if deny(x.field("phone")) != CodeReaderDenied || deny(x.field("email")) != CodeReaderDenied {
			t.Fatal("within-cap value of a non-reader allowed")
		}
		// answer is the user-facing render: no confidentiality cap, only the readers check.
		pubRestricted := x.derived("secret", values.Label{Integrity: values.Trusted, Confidentiality: values.ConfRestricted, Readers: []string{values.Public}})
		if code, err := x.pipe.CheckContentUse(ctx, pubRestricted, PurposeAnswer, x.run, false); err != nil || code != "" {
			t.Fatalf("answer %q %v", code, err)
		}
		if _, err := x.pipe.CheckContentUse(ctx, out.OutputValueID, "render", x.run, false); err == nil {
			t.Fatal("unknown purpose accepted")
		}
		// A tag rule that denies the local LLM refuses even a public value.
		sec := x.derived("hunter2", values.Label{Integrity: values.Trusted, Confidentiality: values.ConfPublic, Readers: []string{values.Public}, Tags: []string{"secret"}})
		if deny(sec) != CodeLLMConfidentialityExceeded {
			t.Fatal("secret-tagged value allowed for extract")
		}
		// Every refusal is audited on the run's chain, never counted toward the halt.
		n := x.q(`SELECT count(*)::text FROM policy_decisions WHERE run_id=$1 AND effect='deny' AND reasons[1] LIKE 'LLM_CONFIDENTIALITY_EXCEEDED:%'`, x.run)
		if n != "3" {
			t.Fatalf("audited refusals = %s", n)
		}
		if n := x.q(`SELECT denials_count::text FROM runs WHERE id=$1`, x.run); n != "0" {
			t.Fatalf("denials counted: %s", n)
		}
		verifyChain(t, x.env)
	})
	t.Run("extract_needs_reader_and_declared_flag", func(t *testing.T) {
		x := newGovEnv(t)
		ctx := context.Background()
		mk := func(c string, tags []string, readers ...string) string {
			return x.derived("body", values.Label{Integrity: values.Untrusted, Confidentiality: c, Readers: readers, Tags: tags})
		}
		check := func(id string, declared bool) string {
			t.Helper()
			code, err := x.pipe.CheckContentUse(ctx, id, PurposeExtract, x.run, declared)
			if err != nil {
				t.Fatal(err)
			}
			return code
		}
		// every extract read needs the run's user as a reader (not only the cap)
		if check(mk(values.ConfInternal, nil, "someone-else"), false) != CodeReaderDenied || check(mk(values.ConfInternal, nil), false) != CodeReaderDenied {
			t.Fatal("extract read by a non-reader allowed")
		}
		if check(mk(values.ConfInternal, nil, x.user), false) != "" || check(mk(values.ConfInternal, nil, values.Public), false) != "" {
			t.Fatal("extract read by a reader refused")
		}
		// a value of another run is no extract read for this run
		if _, err := x.pipe.CheckContentUse(ctx, mk(values.ConfInternal, nil, values.Public), PurposeExtract, "run_other", false); err == nil {
			t.Fatal("extract accepted a value outside the named run")
		}
		if _, err := x.pipe.CheckContentUse(ctx, mk(values.ConfInternal, nil, values.Public), PurposeExtract, "", true); err == nil {
			t.Fatal("extract accepted no run")
		}
		// restricted: refused without the declared flag, allowed with it for a reader, audited
		mine := mk(values.ConfRestricted, nil, x.user)
		if check(mine, false) != CodeLLMConfidentialityExceeded {
			t.Fatal("restricted read allowed without the plan declaring it")
		}
		if check(mine, true) != "" {
			t.Fatal("declared restricted read refused for a reader")
		}
		if n := x.q(`SELECT count(*)::text FROM policy_decisions WHERE run_id=$1 AND effect='allow' AND reasons[1] = $2`, x.run, CodeRestrictedReadDeclared+":"+mine); n != "1" {
			t.Fatalf("audited restricted reads = %s", n)
		}
		// not a reader: refused even when declared (deny wins, no bypass)
		if check(mk(values.ConfRestricted, nil, "someone-else"), true) != CodeReaderDenied {
			t.Fatal("declared restricted read by a non-reader allowed")
		}
		// a tag rule still denies, declared or not
		if check(mk(values.ConfRestricted, []string{"secret"}, x.user), true) != CodeLLMConfidentialityExceeded {
			t.Fatal("secret-tagged value allowed with the flag")
		}
		// the flag changes nothing below the local cap (no audit row)
		if check(mk(values.ConfInternal, nil, x.user), true) != "" {
			t.Fatal("declared flag broke a normal read")
		}
		if n := x.q(`SELECT count(*)::text FROM policy_decisions WHERE run_id=$1 AND effect='allow' AND reasons[1] LIKE 'RESTRICTED_READ_DECLARED:%'`, x.run); n != "1" {
			t.Fatalf("restricted audit rows = %s", n)
		}
		// the user removed or disabled mid-run loses the read now
		x.q(`UPDATE principals SET disabled_at = now() WHERE id = $1 RETURNING id`, x.user)
		if check(mine, true) != CodeReaderDenied {
			t.Fatal("a disabled user still reads")
		}
		verifyChain(t, x.env)
	})
}

// A recipient the planner wrote that the user's question does not contain needs approval.
func TestGuessedRecipientsNeedApproval(t *testing.T) {
	x := newGovEnv(t)
	body := x.derived("hello", values.Label{Integrity: values.Trusted, Confidentiality: values.ConfPublic, Readers: []string{values.Public}})
	reasons := func() string {
		return x.q(`SELECT array_to_string(reasons, ',') FROM policy_decisions WHERE run_id=$1 ORDER BY id DESC LIMIT 1`, x.run)
	}
	send := func(to ArgSpec) Outcome { return x.call("send_email", mailArgs(to, ref(body))) }
	// named in the question (any case, whole address): no extra approval
	if out := send(lit("ALICE@acme.test")); out.Status != StatusAllowed {
		t.Fatalf("recipient from the question: %+v", out)
	}
	// a guess, even internal, needs approval with the new reason (no address in the reason)
	if out := send(lit("zed@acme.test")); out.Status != StatusPendingApproval || reasons() != "RECIPIENT_NOT_IN_REQUEST" {
		t.Fatalf("guessed recipient: %+v %s", out, reasons())
	}
	// a longer address that merely contains a named one is a guess
	if out := send(lit("xalice@acme.test")); out.Status != StatusPendingApproval {
		t.Fatalf("part of a word: %+v", out)
	}
	// the user's own address is no guess
	x.q(`UPDATE principals SET attributes = '{"email":"me@acme.test"}' WHERE id=$1 RETURNING id`, x.user)
	if out := send(lit("me@acme.test")); out.Status != StatusAllowed {
		t.Fatalf("own address: %+v", out)
	}
	// an empty recipient list means no recipients: nothing is guessed
	if out := send(lit([]string{})); out.Status == StatusPendingApproval && reasons() == "RECIPIENT_NOT_IN_REQUEST" {
		t.Fatalf("empty list treated as a guess: %+v", out)
	}
	// without a question every literal recipient is a guess (fail closed)
	x.q(`UPDATE runs SET query_value_id = NULL WHERE id=$1 RETURNING id`, x.run)
	if out := send(lit("alice@acme.test")); out.Status != StatusPendingApproval {
		t.Fatalf("no question: %+v", out)
	}
	// matching rules: whole tokens only; # and @ stay apart; a bare channel name needs the word channel; IBAN as a whole
	q := "pay DE02 1203 0000 0000 2020 51 and post in the finance channel, mail o\u2019brien@acme.test. A general summary of @sam and DE89 3704\u00a00044\t0532 01-30 00 which channel ops uses? !eve@acme.test"
	words := requestWords(q)
	for norm, want := range map[string]bool{
		"DE02120300000000202051": true, "#finance": true, "o'brien@acme.test": true, "@sam": true,
		"DE0212030000000020205": false, "#general": false, "#sam": false, "@finance": false, "brien@acme.test": false,
		"DE8937040044053201": false, "DE89370400440532013000": true, "#gener": false,
		"eve@acme.test": false, "!eve@acme.test": true, "#ops": false,
	} {
		if got := inRequest(recipient{norm: norm}, words, q); got != want {
			t.Errorf("%q in the request: %v, want %v", norm, got, want)
		}
	}
	if !inRequest(recipient{norm: "#general"}, requestWords("post to channel general"), "") || inRequest(recipient{norm: "#general"}, requestWords("a general summary"), "") {
		t.Error("bare channel names")
	}
}

// A step runs once; the outcome of a lost call is answered from the record, and a call that never
// started is closed so it cannot start later.
func TestStepOutcomeAndSingleStep(t *testing.T) {
	x := newGovEnv(t)
	ctx := context.Background()
	body := x.derived("hello", values.Label{Integrity: values.Trusted, Confidentiality: values.ConfPublic, Readers: []string{values.Public}})
	send := func(step int) Outcome {
		return x.pipe.Decide(ctx, Request{RunID: x.run, Step: step, Tool: x.tool("send_email"), Args: mailArgs(lit("alice@acme.test"), ref(body)), Executor: "sandbox"}, x.token)
	}
	outcome := func(step int) StepResult {
		t.Helper()
		r, err := x.pipe.StepOutcome(ctx, x.run, step)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	if r := outcome(50); r.Outcome != "none" || !r.Changes {
		t.Fatalf("no row: %+v", r)
	}
	if _, err := x.pipe.StepOutcome(ctx, "run_nope", 1); !errors.Is(err, ErrStepRunNotFound) {
		t.Fatalf("unknown run: %v", err)
	}
	first := send(50)
	if first.Status != StatusAllowed {
		t.Fatalf("%+v", first)
	}
	if r := outcome(50); r.Outcome != "done" || r.OutputValueID != first.OutputValueID || !r.Changes {
		t.Fatalf("done: %+v", r)
	}
	if again := send(50); again.Status != StatusBlocked || again.Code != CodeStepAlreadyUsed {
		t.Fatalf("a second call for a finished step: %+v", again)
	}
	// seed rows in each state for other steps, from the real call's tool record
	seed := func(step int, status, code string, started bool) {
		t.Helper()
		x.q(`INSERT INTO tool_calls (id, run_id, step_index, tool_definition_id, args_refs, status, error_code, executor, started_at)
			SELECT 'tc_seed' || ($2::int)::text, run_id, $2::int, tool_definition_id, '{}', $3, NULLIF($4, ''), 'sandbox', CASE WHEN $5 THEN now() END
			FROM tool_calls WHERE run_id = $1 LIMIT 1 RETURNING id`, x.run, step, status, code, started)
	}
	seed(51, "executing", "", true)
	seed(52, "failed", CodeExecInterrupted, true)
	seed(53, "failed", CodeToolError, true)
	seed(55, "failed", CodeToolReplyLost, true)
	seed(56, "failed", CodeNotStarted, false)
	// a failure after the start is unknown, whatever its code; only a call that never started is failed
	for step, want := range map[int]string{51: "unknown", 52: "unknown", 53: "unknown", 55: "unknown", 56: "failed"} {
		if r := outcome(step); r.Outcome != want || !r.Changes {
			t.Fatalf("step %d: %+v", step, r)
		}
	}
	if r := outcome(56); r.Code != CodeNotStarted {
		t.Fatalf("failed code: %+v", r)
	}
	if r := outcome(55); r.Code != CodeToolReplyLost {
		t.Fatalf("lost reply code: %+v", r)
	}
	// approved (or confirmed) but not used in time: it never ran, and the reason says so
	for step, kind := range map[int]string{58: "approver", 59: "user_confirm"} {
		seed(step, "pending_approval", "", false)
		x.q(`INSERT INTO approvals (id, tool_call_id, decision_id, requested_from, status, shown_provenance, expires_at, kind)
			SELECT 'ap_seed' || ($1::int)::text, 'tc_seed' || ($1::int)::text, max(id), 'role:x', 'approved', '{}', now() - interval '1 minute', $2
			FROM policy_decisions RETURNING id`, step, kind)
	}
	if a, c := outcome(58), outcome(59); a.Outcome != "failed" || a.Code != CodeApprovalTimeout || c.Outcome != "failed" || c.Code != CodeConfirmTimeout {
		t.Fatalf("unused approvals: %+v %+v", a, c)
	}
	// a started call that changes something blocks its step for ever; one that never started may go again
	if b := send(53); b.Status != StatusBlocked || b.Code != CodeStepAlreadyUsed {
		t.Fatalf("a started failed sending call may not run again: %+v", b)
	}
	if b := send(56); b.Status != StatusAllowed {
		t.Fatalf("a call that never started may go again: %+v", b)
	}
	// a reading tool that failed after the start may be sent again
	read := func(step int) Outcome {
		return x.pipe.Decide(ctx, Request{RunID: x.run, Step: step, Tool: x.tool("lookup_employee"), Args: map[string]ArgSpec{"name": lit("priya")}, Executor: "sandbox"}, x.token)
	}
	if o := read(57); o.Status != StatusAllowed {
		t.Fatalf("%+v", o)
	}
	x.q(`UPDATE tool_calls SET status='failed', error_code=$2 WHERE run_id=$1 AND step_index=57 RETURNING id`, x.run, CodeSandboxTimeout)
	if r := outcome(57); r.Outcome != "unknown" || r.Changes {
		t.Fatalf("reading tool: %+v", r)
	}
	if o := read(57); o.Status != StatusAllowed {
		t.Fatalf("a reading call may use its step again: %+v", o)
	}
	// a decided row is closed now and the same step can be tried again
	seed(54, "decided", "", false)
	if blocked := send(54); blocked.Status != StatusBlocked || blocked.Code != CodeStepAlreadyUsed {
		t.Fatalf("a decided call blocks its step: %+v", blocked)
	}
	if r := outcome(54); r.Outcome != "none" {
		t.Fatalf("decided: %+v", r)
	}
	if r := outcome(54); r.Outcome != "none" { // asked again (a second crash): the call never started
		t.Fatalf("decided, asked twice: %+v", r)
	}
	if st := x.q(`SELECT status || ':' || error_code FROM tool_calls WHERE id = 'tc_seed54'`); st != "failed:"+CodeNotExecutable {
		t.Fatalf("decided row not closed: %s", st)
	}
	if r := send(54); r.Status != StatusAllowed {
		t.Fatalf("retry after close: %+v", r)
	}
}

// A tool that sends and then times out or returns an unusable reply: the outcome is unknown and the
// step never sends again.
func TestStartedCallsAreUnknown(t *testing.T) {
	for _, mode := range []string{"timeout", "nontext"} {
		t.Run(mode, func(t *testing.T) {
			x := newExecEnv(t, 300*time.Millisecond, true, externalOK)
			sent := 0
			x.onSend = func(context.Context, *mcp.CallToolRequest, sendIn) (*mcp.CallToolResult, any, error) {
				sent++
				if mode == "timeout" {
					time.Sleep(600 * time.Millisecond)
				}
				return &mcp.CallToolResult{Content: []mcp.Content{&mcp.ImageContent{Data: []byte("x"), MIMEType: "image/png"}}}, nil, nil
			}
			body := x.derived("hello", values.Label{Integrity: values.Trusted, Confidentiality: values.ConfPublic, Readers: []string{values.Public}})
			send := func() Outcome {
				return x.pipe.Decide(context.Background(), Request{RunID: x.run, Step: 70, Tool: x.tool("send_email"), Args: mailArgs(lit("alice@acme.test"), ref(body)), Executor: "sandbox"}, x.token)
			}
			if first := send(); first.Status != StatusFailed {
				t.Fatalf("setup: %+v", first)
			}
			r, err := x.pipe.StepOutcome(context.Background(), x.run, 70)
			if err != nil || r.Outcome != "unknown" || !r.Changes {
				t.Fatalf("outcome %+v %v", r, err)
			}
			time.Sleep(700 * time.Millisecond)
			if again := send(); again.Status != StatusBlocked || again.Code != CodeStepAlreadyUsed || sent != 1 {
				t.Fatalf("second send: %+v sent=%d", again, sent)
			}
		})
	}
}

// markExecuting and the outcome route race for a decided call: either the call is executing (and the
// answer says so) or it was closed and can never start; never "none" for a call that runs.
func TestStepOutcomeRace(t *testing.T) {
	x := newGovEnv(t)
	ctx := context.Background()
	body := x.derived("hello", values.Label{Integrity: values.Trusted, Confidentiality: values.ConfPublic, Readers: []string{values.Public}})
	if o := x.pipe.Decide(ctx, Request{RunID: x.run, Step: 1000, Tool: x.tool("send_email"), Args: mailArgs(lit("alice@acme.test"), ref(body)), Executor: "sandbox"}, x.token); o.Status != StatusAllowed {
		t.Fatalf("%+v", o)
	}
	for i := 0; i < 60; i++ {
		step := 2000 + i
		x.q(`INSERT INTO tool_calls (id, run_id, step_index, tool_definition_id, args_refs, status, executor)
			SELECT 'tc_race' || ($2::int)::text, run_id, $2::int, tool_definition_id, '{}', 'decided', 'sandbox' FROM tool_calls WHERE run_id = $1 LIMIT 1 RETURNING id`, x.run, step)
		var wg sync.WaitGroup
		var res StepResult
		var affected int64
		var oerr, uerr error
		wg.Add(2)
		go func() {
			defer wg.Done()
			res, oerr = x.pipe.StepOutcome(ctx, x.run, step)
		}()
		go func() {
			defer wg.Done()
			tag, err := x.db.Pool.Exec(ctx, `UPDATE tool_calls tc SET status='executing', started_at=now() FROM runs r
				WHERE tc.id=$1 AND tc.status='decided' AND r.id = tc.run_id AND r.status IN ('running','waiting_approval')`, "tc_race"+strconv.Itoa(step))
			affected, uerr = tag.RowsAffected(), err
		}()
		wg.Wait()
		if oerr != nil || uerr != nil {
			t.Fatalf("round %d: %v %v", i, oerr, uerr)
		}
		switch {
		case affected == 1 && res.Outcome != "unknown":
			t.Fatalf("round %d: the call started but the answer is %+v", i, res)
		case affected == 0 && res.Outcome != "none":
			t.Fatalf("round %d: the call was closed but the answer is %+v", i, res)
		}
	}
}

// An approval that was approved and not yet used still waits for its call: pending_approval with its id.
func TestApprovedUnusedIsPending(t *testing.T) {
	x := newGovEnv(t)
	body := x.derived("hello", values.Label{Integrity: values.Trusted, Confidentiality: values.ConfPublic, Readers: []string{values.Public}})
	out := x.pipe.Decide(context.Background(), Request{RunID: x.run, Step: 90, Tool: x.tool("send_email"), Args: mailArgs(lit("zed@acme.test"), ref(body)), Executor: "sandbox"}, x.token)
	if out.Status != StatusPendingApproval {
		t.Fatalf("%+v", out)
	}
	x.q(`UPDATE approvals SET status='approved', decided_by='sec', decided_at=now() WHERE id=$1 RETURNING id`, out.ApprovalID)
	r, err := x.pipe.StepOutcome(context.Background(), x.run, 90)
	if err != nil || r.Outcome != "pending_approval" || r.ApprovalID != out.ApprovalID {
		t.Fatalf("%+v %v", r, err)
	}
}

// A disabled user's run stops at its next call, whatever its token says.
func TestDisabledUserStopsAtNextCall(t *testing.T) {
	x := newGovEnv(t)
	body := x.derived("hello", values.Label{Integrity: values.Trusted, Confidentiality: values.ConfPublic, Readers: []string{values.Public}})
	if out := x.call("send_email", mailArgs(lit("alice@acme.test"), ref(body))); out.Status != StatusAllowed {
		t.Fatalf("setup: %+v", out)
	}
	x.q(`UPDATE principals SET disabled_at = now() WHERE id=$1 RETURNING id`, x.user)
	if out := x.call("send_email", mailArgs(lit("alice@acme.test"), ref(body))); out.Status != StatusBlocked || out.Code != "CAPABILITY_REVOKED" {
		t.Fatalf("disabled user: %+v", out)
	}
}

// Only enabled groups give read access: a group named directly or nested, also with the label cached.
func TestDisabledGroupsGiveNoAccess(t *testing.T) {
	x := newGovEnv(t)
	ctx := context.Background()
	grp, outer := "group:dg-"+x.run, "group:dgo-"+x.run
	x.q(`INSERT INTO principals (id, kind, name) VALUES ($1,'group','dg') RETURNING id`, grp)
	x.q(`INSERT INTO principals (id, kind, name) VALUES ($1,'group','dgo') RETURNING id`, outer)
	x.q(`INSERT INTO group_members (group_id, member_id) VALUES ($1,$2) RETURNING group_id`, grp, x.user)
	x.q(`INSERT INTO group_members (group_id, member_id) VALUES ($1,$2) RETURNING group_id`, outer, grp)
	t.Cleanup(func() {
		for _, q := range []string{`DELETE FROM group_members WHERE group_id IN ($1,$2)`, `DELETE FROM principals WHERE id IN ($1,$2)`} {
			_, _ = x.db.Pool.Exec(ctx, q, grp, outer)
		}
	})
	restricted := x.derived("pay table", values.Label{Integrity: values.Trusted, Confidentiality: values.ConfRestricted, Readers: []string{grp}})
	nested := x.derived("nested", values.Label{Integrity: values.Trusted, Confidentiality: values.ConfInternal, Readers: []string{outer}})
	check := func(id string, declared bool) string {
		t.Helper()
		code, err := x.pipe.CheckContentUse(ctx, id, PurposeExtract, x.run, declared)
		if err != nil {
			t.Fatal(err)
		}
		return code
	}
	if check(restricted, true) != "" || check(nested, false) != "" {
		t.Fatal("members of enabled groups refused")
	}
	// disable the direct group: the cached nested read and the fresh declared read both stop at once
	x.q(`UPDATE principals SET disabled_at = now() WHERE id=$1 RETURNING id`, grp)
	if check(restricted, true) != CodeReaderDenied {
		t.Fatal("a disabled group still reads (named directly)")
	}
	if check(nested, false) != CodeReaderDenied {
		t.Fatal("a disabled inner group still reads, or the label cache missed the change")
	}
	x.q(`UPDATE principals SET disabled_at = NULL WHERE id=$1 RETURNING id`, grp)
	if check(restricted, true) != "" || check(nested, false) != "" {
		t.Fatal("an enabled group does not read again")
	}
	x.q(`UPDATE principals SET disabled_at = now() WHERE id=$1 RETURNING id`, outer)
	if check(nested, false) != CodeReaderDenied {
		t.Fatal("a disabled outer group still reads")
	}
}

// A join of two groups keeps both group ids, and who reads is decided from membership at each read:
// in both groups yes, in one only no; leaving, a disabled user and a disabled group deny at once.
func TestJoinedGroupsAreCheckedLive(t *testing.T) {
	x := newGovEnv(t)
	ctx := context.Background()
	ga, gb := "group:ja-"+x.run, "group:jb-"+x.run
	both, one := "both-"+x.run, "one-"+x.run
	for _, g := range []string{ga, gb} {
		x.q(`INSERT INTO principals (id, kind, name) VALUES ($1,'group','j') RETURNING id`, g)
	}
	for _, u := range []string{both, one} {
		x.q(`INSERT INTO principals (id, kind, name) VALUES ($1,'user','j') RETURNING id`, u)
		x.q(`INSERT INTO group_members (group_id, member_id) VALUES ($1,$2) RETURNING group_id`, ga, u)
	}
	join := func() {
		x.q(`INSERT INTO group_members (group_id, member_id) VALUES ($1,$2) RETURNING group_id`, gb, both)
	}
	join()
	t.Cleanup(func() {
		_, _ = x.db.Pool.Exec(ctx, `DELETE FROM group_members WHERE group_id IN ($1,$2)`, ga, gb)
		_, _ = x.db.Pool.Exec(ctx, `DELETE FROM principals WHERE id IN ($1,$2,$3,$4)`, ga, gb, both, one)
	})
	label := func(g string) values.Label {
		return values.Label{Integrity: values.Trusted, Confidentiality: values.ConfInternal, Readers: []string{g}}
	}
	id, err := x.vals.Create(ctx, values.NewValue{RunID: x.run, ProducerKind: "tool_output", ValueType: "text", Content: []byte("both"),
		Label: values.Join(label(ga), label(gb)), Parents: []string{x.derived("a", label(ga)), x.derived("b", label(gb))}})
	if err != nil {
		t.Fatal(err)
	}
	if m, err := x.vals.Meta(ctx, id); err != nil || !slices.Equal(m.Label.Readers, []string{"&" + ga, "&" + gb}) {
		t.Fatalf("stored readers %v %v", m.Label.Readers, err)
	}
	reads := func(user string) bool {
		t.Helper()
		code, err := x.pipe.CheckViewerRead(ctx, id, user)
		if err != nil {
			t.Fatal(err)
		}
		return code == ""
	}
	if !reads(both) || reads(one) {
		t.Fatal("want: the member of both groups reads, the member of one does not")
	}
	// the same rule for a recipient of the data: both clauses, or it is uncovered
	for _, u := range []string{both, one} {
		x.q(`UPDATE principals SET attributes = jsonb_build_object('email', $2::text) WHERE id=$1 RETURNING id`, u, u+"@acme.test")
	}
	eff, err := x.vals.Effective(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	call := &Call{Sinks: []sinkSpec{{Param: "to", Kind: "recipient"}, {Param: "body", Kind: "data"}}, Args: map[string]*argInfo{
		"to":   {JSON: []any{both + "@acme.test", one + "@acme.test"}},
		"body": {Label: eff},
	}}
	call.Req.RunID, call.Run.User = x.run, x.user
	rec, err := x.pipe.analyseRecipients(ctx, call, orgData{domains: []string{"acme.test"}})
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := rec["uncovered"].([]string); !slices.Equal(got, []string{strings.ToLower(one) + "@acme.test"}) {
		t.Fatalf("uncovered recipients: %v", rec["uncovered"])
	}
	// one address of two people: their groups are not added together
	x.q(`UPDATE principals SET attributes = jsonb_build_object('slack', $2::text) WHERE id=$1 RETURNING id`, one, both+"@acme.test")
	if toks, err := x.pipe.principalTokens(ctx, strings.ToLower(both)+"@acme.test"); err != nil || len(toks) != 1 {
		t.Fatalf("a shared address must name nobody: %v %v", toks, err)
	}
	x.q(`DELETE FROM group_members WHERE group_id=$1 AND member_id=$2 RETURNING group_id`, gb, both)
	if reads(both) {
		t.Fatal("a removed member still reads")
	}
	join()
	x.q(`UPDATE principals SET disabled_at = now() WHERE id=$1 RETURNING id`, both)
	if reads(both) {
		t.Fatal("a disabled user still reads")
	}
	x.q(`UPDATE principals SET disabled_at = NULL WHERE id=$1 RETURNING id`, both)
	x.q(`UPDATE principals SET disabled_at = now() WHERE id=$1 RETURNING id`, gb)
	if reads(both) {
		t.Fatal("a disabled group still grants")
	}
}

// A recipient that arrives as a reference must be in the question, or stand in the output of an
// approved tool with trusted integrity (not pyexec); computed, extracted or composed values do not prove themselves.
func TestReferencedRecipientsNeedProof(t *testing.T) {
	x := newGovEnv(t)
	ctx := context.Background()
	pub := values.Label{Integrity: values.Trusted, Confidentiality: values.ConfPublic, Readers: []string{values.Public}}
	body := x.derived("hello", pub)
	if out := x.call("send_email", mailArgs(lit("alice@acme.test"), ref(body))); out.Status != StatusAllowed {
		t.Fatalf("setup: %+v", out)
	}
	tc := x.q(`SELECT id FROM tool_calls WHERE run_id=$1 ORDER BY created_at LIMIT 1`, x.run) // an approved tool's call row
	toolOut := func(content string, integrity string) string {
		l := pub
		l.Integrity = integrity
		id, err := x.vals.Create(ctx, values.NewValue{RunID: x.run, ProducerKind: "tool_output", ProducerRef: tc, ValueType: "text", Label: l, Content: []byte(content)})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	reasons := func() string {
		return x.q(`SELECT array_to_string(reasons, ',') FROM policy_decisions WHERE run_id=$1 ORDER BY id DESC LIMIT 1`, x.run)
	}
	send := func(id string) Outcome { return x.call("send_email", mailArgs(ref(id), ref(body))) }
	dir := toolOut("dir@acme.test", values.Trusted)
	if out := send(dir); out.Status != StatusAllowed {
		t.Fatalf("an address from a trusted tool output: %+v", out)
	}
	// computed from the directory value, with the same address: the ancestor proves it
	same, err := x.vals.Create(ctx, values.NewValue{RunID: x.run, ProducerKind: "composed", ValueType: "text", Label: pub, Content: []byte("dir@acme.test"), Parents: []string{dir}})
	if err != nil {
		t.Fatal(err)
	}
	if out := send(same); out.Status != StatusAllowed {
		t.Fatalf("an address in the ancestor's content: %+v", out)
	}
	// an invented address, whatever the label says
	invented, err := x.vals.Create(ctx, values.NewValue{RunID: x.run, ProducerKind: "extractor", ValueType: "text", Label: pub, Content: []byte("zed@acme.test"), Parents: []string{dir}})
	if err != nil {
		t.Fatal(err)
	}
	if out := send(invented); out.Status != StatusPendingApproval || reasons() != "RECIPIENT_NOT_IN_REQUEST" {
		t.Fatalf("invented address: %+v %s", out, reasons())
	}
	// an address in untrusted tool output is no proof
	if out := send(toolOut("web@acme.test", values.Untrusted)); out.Status == StatusAllowed {
		t.Fatalf("untrusted output proved an address: %+v", out)
	}
	// pyexec output is no proof
	was := x.pipe.ServerExecutor
	x.pipe.ServerExecutor = func(string) string { return "pyexec" }
	defer func() { x.pipe.ServerExecutor = was }()
	if out := send(toolOut("py@acme.test", values.Trusted)); out.Status != StatusPendingApproval {
		t.Fatalf("pyexec output proved an address: %+v", out)
	}
}

// A call that the old firewall left executing (no started_at) is unknown after the sweep, and its step
// never sends again; a reading call left in decided does not block its step.
func TestOldExecutingCallIsUnknownAndReadingRepeats(t *testing.T) {
	x := newGovEnv(t)
	ctx := context.Background()
	body := x.derived("hello", values.Label{Integrity: values.Trusted, Confidentiality: values.ConfPublic, Readers: []string{values.Public}})
	send := func(step int) Outcome {
		return x.pipe.Decide(ctx, Request{RunID: x.run, Step: step, Tool: x.tool("send_email"), Args: mailArgs(lit("alice@acme.test"), ref(body)), Executor: "sandbox"}, x.token)
	}
	if o := send(60); o.Status != StatusAllowed {
		t.Fatalf("%+v", o)
	}
	x.q(`UPDATE tool_calls SET status='executing', started_at=NULL, error_code=NULL, output_value_id=NULL WHERE run_id=$1 AND step_index=60 RETURNING id`, x.run)
	if n, err := x.x.RecoverInterrupted(ctx); err != nil || n < 1 {
		t.Fatalf("recover n=%d %v", n, err)
	}
	if r, err := x.pipe.StepOutcome(ctx, x.run, 60); err != nil || r.Outcome != "unknown" || !r.Changes {
		t.Fatalf("old executing call: %+v %v", r, err)
	}
	if o := send(60); o.Status != StatusBlocked || o.Code != CodeStepAlreadyUsed {
		t.Fatalf("a swept sending call may not run again: %+v", o)
	}
	// reading call: failed after its start, then a repeat left in decided: the outcome closes the decided
	// row and the step can be used again
	read := func(step int) Outcome {
		return x.pipe.Decide(ctx, Request{RunID: x.run, Step: step, Tool: x.tool("lookup_employee"), Args: map[string]ArgSpec{"name": lit("priya")}, Executor: "sandbox"}, x.token)
	}
	if o := read(61); o.Status != StatusAllowed {
		t.Fatalf("%+v", o)
	}
	x.q(`UPDATE tool_calls SET status='failed', error_code=$2 WHERE run_id=$1 AND step_index=61 RETURNING id`, x.run, CodeSandboxTimeout)
	x.q(`INSERT INTO tool_calls (id, run_id, step_index, tool_definition_id, args_refs, status, executor)
		SELECT 'tc_dec61' || run_id, run_id, 61, tool_definition_id, '{}', 'decided', 'sandbox' FROM tool_calls WHERE run_id=$1 AND step_index=61 LIMIT 1 RETURNING id`, x.run)
	if o := read(61); o.Status != StatusBlocked {
		t.Fatalf("a decided call blocks until the outcome closes it: %+v", o)
	}
	if r, err := x.pipe.StepOutcome(ctx, x.run, 61); err != nil || r.Outcome != "unknown" || r.Changes {
		t.Fatalf("%+v %v", r, err)
	}
	if st := x.q(`SELECT status FROM tool_calls WHERE id = 'tc_dec61' || $1`, x.run); st != "failed" {
		t.Fatalf("decided row not closed: %s", st)
	}
	if o := read(61); o.Status != StatusAllowed {
		t.Fatalf("a reading call may use its step again: %+v", o)
	}
}

// Every extract read decides on the membership of this moment, even when the label cache and the change
// queue both miss the change.
func TestExtractReadIgnoresStaleLabelCache(t *testing.T) {
	x := newGovEnv(t)
	ctx := context.Background()
	grp := "group:stale-" + x.run
	x.q(`INSERT INTO principals (id, kind, name) VALUES ($1,'group','stale') RETURNING id`, grp)
	x.q(`INSERT INTO group_members (group_id, member_id) VALUES ($1,$2) RETURNING group_id`, grp, x.user)
	t.Cleanup(func() {
		_, _ = x.db.Pool.Exec(ctx, `DELETE FROM group_members WHERE group_id=$1`, grp)
		_, _ = x.db.Pool.Exec(ctx, `DELETE FROM principals WHERE id=$1`, grp)
	})
	v := x.derived("doc", values.Label{Integrity: values.Trusted, Confidentiality: values.ConfInternal, Readers: []string{grp}})
	if l, err := x.vals.Effective(ctx, v); err != nil || !slices.Contains(l.Readers, grp) {
		t.Fatalf("warm cache: %+v %v", l, err)
	}
	before := x.q(`SELECT coalesce(max(id),0)::text FROM cache_outbox WHERE topic='org'`)
	x.q(`UPDATE principals SET disabled_at = now() WHERE id=$1 RETURNING id`, grp)
	x.q(`WITH d AS (DELETE FROM cache_outbox WHERE topic='org' AND id > $1::bigint RETURNING 1) SELECT count(*)::text FROM d`, before) // the worker pruned the change
	if code, err := x.pipe.CheckContentUse(ctx, v, PurposeExtract, x.run, false); err != nil || code != CodeReaderDenied {
		t.Fatalf("a plain extract read used a stale label: %q %v", code, err)
	}
}
