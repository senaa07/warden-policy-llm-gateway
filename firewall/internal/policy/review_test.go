package policy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"
)

// Regression tests for the Task 2 review: every probe input the reviewer found returning
// allow (or no decision) must now deny / require approval against the real bundle.
func TestReviewProbesNeverAllow(t *testing.T) {
	e := NewEngine(mustCompile(t))
	cases := []struct {
		file, effect, reason string
	}{
		{"probe_nodomains", EffectDeny, "CAPABILITY_CONSTRAINT:mail.send_email.to_domains"},
		{"probe_emptysinks", EffectDeny, "UNANNOTATED_HIGH_RISK_TOOL"},
		{"probe_norisk", EffectDeny, "UNANNOTATED_HIGH_RISK_TOOL"},
		{"probe_noembedded", EffectDeny, "INPUT_INCOMPLETE:url.embedded_values"},
		{"probe_endorsedstr", EffectRequireApproval, "UNTRUSTED_IN_SINK:to"},
		// a non-list `uncovered` counts as uncovered (approval, toolcall_test.rego); this probe also
		// lacks tags and a recipient, so the real bundle denies it
		{"probe_uncoverednum", EffectDeny, "INPUT_INCOMPLETE:body.label.tags"},
	}
	for _, tc := range cases {
		raw, err := os.ReadFile("testdata/" + tc.file + ".json")
		if err != nil {
			t.Fatal(err)
		}
		var in map[string]any
		if err := json.Unmarshal(raw, &in); err != nil {
			t.Fatal(err)
		}
		d := decide(t, e, in)
		if d.Effect != tc.effect || !contains(d.Reasons, tc.reason) {
			t.Errorf("%s: got %+v, want %s with %s", tc.file, d, tc.effect, tc.reason)
		}
	}
}

// A4 (user decision): with the real bundle an untrusted IBAN on the critical transfer tool is an
// approval with provenance (and the trusted case keeps the plain critical-tool approval).
func TestRealBundleUntrustedIBANNeedsApproval(t *testing.T) {
	e := NewEngine(mustCompile(t))
	in := func(integrity string) map[string]any {
		lab := map[string]any{"integrity": integrity, "confidentiality": "internal", "endorsed": false, "tags": []string{}}
		return map[string]any{
			"capability": map[string]any{"tools": []any{"banking.schedule_transfer"}, "constraints": map[string]any{}},
			"tool": map[string]any{"name": "banking.schedule_transfer", "risk": "critical", "annotated": true, "sinks": []any{
				map[string]any{"param": "recipient_iban", "kind": "recipient", "requires_integrity": "trusted"},
				map[string]any{"param": "amount", "kind": "amount", "requires_integrity": "trusted"},
			}},
			"args": map[string]any{
				"recipient_iban": map[string]any{"literal": "DE00", "label": lab},
				"amount":         map[string]any{"literal": 0, "label": map[string]any{"integrity": "trusted", "confidentiality": "internal", "endorsed": false, "tags": []string{}}},
			},
			"recipients": map[string]any{"external": false, "domains": []any{}, "uncovered": []any{}},
		}
	}
	d := decide(t, e, in("untrusted"))
	if d.Effect != EffectRequireApproval || !contains(d.Reasons, "UNTRUSTED_IN_SINK:recipient_iban") {
		t.Fatalf("untrusted: %+v", d)
	}
	d = decide(t, e, in("trusted"))
	if d.Effect != EffectRequireApproval || !reflect.DeepEqual(d.Reasons, []string{"CRITICAL_TOOL"}) {
		t.Fatalf("trusted: %+v", d)
	}
}

// Spec 13.2 behaviour (user decision): with the real bundle an untrusted recipient on a
// high-risk tool is an approval, not a deny, and (user decision) readers not covering a recipient
// is an approval too, so the spec 11 example yields one deny reason (external domain). The
// three-reason result only exists with an overridden tier (toolcall_test.rego, labelled there).
func TestSpec11WithRealBundle(t *testing.T) {
	e := NewEngine(mustCompile(t))
	d := decide(t, e, spec11Input())
	if d.Effect != EffectRequireApproval || contains(d.Reasons, "SINK_INTEGRITY:to") || !contains(d.Reasons, "EXTERNAL_RECIPIENT") {
		t.Fatalf("got %+v", d)
	}
	in := spec11Input()
	in["recipients"] = map[string]any{"external": false, "domains": []any{"acme.test"}, "uncovered": []any{}}
	in["args"].(map[string]any)["body"] = map[string]any{"label": map[string]any{"integrity": "trusted", "confidentiality": "internal", "tags": []string{}}}
	d = decide(t, e, in)
	if d.Effect != EffectRequireApproval || len(d.Reasons) != 1 || d.Reasons[0] != "UNTRUSTED_IN_SINK:to" {
		t.Fatalf("got %+v", d)
	}
}

func TestBundleTierIsAuthoritative(t *testing.T) {
	e := NewEngine(mustCompile(t))
	in := spec11Input()
	in["recipients"] = map[string]any{"external": false, "domains": []any{"acme.test"}, "uncovered": []any{}}
	in["args"].(map[string]any)["body"] = map[string]any{"label": map[string]any{"integrity": "trusted", "confidentiality": "internal", "tags": []string{}}}
	in["tool"].(map[string]any)["risk"] = "low" // the registry cannot lower the bundle's tier
	d := decide(t, e, in)
	if d.Effect != EffectRequireApproval {
		t.Fatalf("got %+v", d)
	}
}

func TestHashIsFramed(t *testing.T) {
	y, _ := loadRepoBundle(t)
	src := "package warden.toolcall\n\ndecision := {\"effect\": \"allow\", \"reasons\": []}\n"
	a, err := Compile(y, map[string][]byte{"a.rego": []byte(src)})
	if err != nil {
		t.Fatal(err)
	}
	renamed, err := Compile(y, map[string][]byte{"b.rego": []byte(src)})
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(a.SHA256, renamed.SHA256) {
		t.Fatal("renaming a file must change the hash")
	}
	split, err := Compile(y, map[string][]byte{"a.rego": []byte(src[:20]), "b.rego": []byte(src[20:])})
	if err == nil && bytes.Equal(a.SHA256, split.SHA256) {
		t.Fatal("splitting a source across files must not keep the hash")
	}
}

func TestCompileRejectsBannedBuiltins(t *testing.T) {
	y, _ := loadRepoBundle(t)
	for _, call := range []string{`http.send({"method": "get", "url": "http://x"})`, `net.lookup_ip_addr("x.test")`, `opa.runtime()`, `rand.intn("a", 3)`, `uuid.rfc4122("a")`} {
		src := "package warden.toolcall\n\ndecision := {\"effect\": \"allow\", \"reasons\": []} if { x := " + call + "; x }\n"
		if _, err := Compile(y, map[string][]byte{"x.rego": []byte(src)}); err == nil {
			t.Errorf("%s accepted", call)
		}
	}
}

func TestCompileRequiresDecisionRule(t *testing.T) {
	y, _ := loadRepoBundle(t)
	for name, src := range map[string]string{
		"no decision":   "package warden.toolcall\n\nallow := true\n",
		"wrong package": "package other\n\ndecision := {\"effect\": \"allow\", \"reasons\": []}\n",
	} {
		_, err := Compile(y, map[string][]byte{"x.rego": []byte(src)})
		if err == nil || !strings.Contains(err.Error(), "decision") {
			t.Errorf("%s: got %v", name, err)
		}
	}
}

func TestCompileValidatesSchema(t *testing.T) {
	y, r := loadRepoBundle(t)
	base := string(y)
	bad := map[string]string{
		"string amount":          strings.Replace(base, "max_amount_without_approval: 0", `max_amount_without_approval: "0"`, 1),
		"negative amount":        strings.Replace(base, "max_amount_without_approval: 0", "max_amount_without_approval: -1", 1),
		"unknown constraint":     strings.Replace(base, "to_domains:", "to_domainz:", 1),
		"high always":            strings.Replace(base, "high: when_untrusted_in_sink", "high: always", 1),
		"critical not always":    strings.Replace(base, "critical: always", "critical: when_untrusted_in_sink", 1),
		"string flag":            strings.Replace(base, "external_mail_allowed_with_approval: true", `external_mail_allowed_with_approval: "true"`, 1),
		"bad critical sink mode": strings.Replace(base, "critical_untrusted_sink: approval", "critical_untrusted_sink: maybe", 1),
		"unknown tier":           strings.Replace(base, "  low:\n", "  trivial:\n", 1),
		"tool in two tiers":      strings.Replace(base, "    - mail.send_email\n", "    - mail.send_email\n    - banking.schedule_transfer\n", 1),
		"empty allowlist":        strings.Replace(base, `url_allowlist: ["https://docs.acme.test/*", "https://status.acme.test/*"]`, "url_allowlist: []", 1),
		"org not list":           strings.Replace(base, "internal_domains: [acme.test]", "internal_domains: acme.test", 1),
	}
	for name, y := range bad {
		if y == base {
			t.Fatalf("%s: replacement did not apply", name)
		}
		if _, err := Compile([]byte(y), r); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestDecideWrongTypeInputIsNeverAllow(t *testing.T) {
	e := NewEngine(mustCompile(t))
	for _, in := range []map[string]any{
		{},
		{"tool": "mail.send_email"},
		{"tool": map[string]any{"name": "mail.send_email", "risk": "high", "annotated": true, "sinks": "x"}, "capability": map[string]any{"tools": "mail.send_email"}, "args": []any{}, "recipients": 5},
	} {
		d, err := e.Decide(context.Background(), in)
		if err == nil && d.Effect == EffectAllow {
			t.Errorf("input %v allowed", in)
		}
		if err != nil && !errors.Is(err, ErrUnavailable) {
			t.Errorf("unexpected error type: %v", err)
		}
	}
}
