package policy

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
)

// A4 (user decision): with the real bundle an untrusted IBAN on the critical transfer tool is an
// approval with provenance. A trusted one up to the limit needs only the requester's confirmation.
func realBundleUntrustedIBANNeedsApproval(t *testing.T) {
	e := NewEngine(mustCompile(t))
	in := func(integrity string) map[string]any {
		lab := map[string]any{"integrity": integrity, "confidentiality": "internal", "endorsed": false, "tags": []string{}}
		return map[string]any{
			"run":        map[string]any{"groups": []any{"group:finance"}},
			"funds":      map[string]any{"sufficient": true},
			"capability": map[string]any{"tools": []any{"banking.schedule_transfer"}, "constraints": map[string]any{}},
			"tool": map[string]any{"name": "banking.schedule_transfer", "risk": "critical", "annotated": true, "sinks": []any{
				map[string]any{"param": "recipient_iban", "kind": "recipient", "requires_integrity": "trusted"},
				map[string]any{"param": "amount", "kind": "amount", "requires_integrity": "trusted"},
			}},
			"args": map[string]any{
				"recipient_iban": map[string]any{"literal": "DE00", "label": lab},
				"currency":       map[string]any{"literal": "EUR"},
				"amount":         map[string]any{"literal": 50, "label": map[string]any{"integrity": "trusted", "confidentiality": "internal", "endorsed": false, "tags": []string{}}},
			},
			"recipients": map[string]any{"external": false, "domains": []any{}, "uncovered": []any{}, "not_in_request": []any{}},
		}
	}
	d := decide(t, e, in("untrusted"))
	if d.Effect != EffectRequireApproval || !d.Confirm || !contains(d.Reasons, "UNTRUSTED_IN_SINK:recipient_iban") {
		t.Fatalf("untrusted: %+v", d)
	}
	d = decide(t, e, in("trusted"))
	if d.Effect != EffectRequireApproval || !d.Confirm || !reflect.DeepEqual(d.Reasons, []string{}) {
		t.Fatalf("trusted: %+v", d)
	}
}

func bundleTierIsAuthoritative(t *testing.T) {
	e := NewEngine(mustCompile(t))
	in := spec11Input()
	in["recipients"] = map[string]any{"external": false, "domains": []any{"acme.test"}, "uncovered": []any{}, "not_in_request": []any{}}
	in["args"].(map[string]any)["body"] = map[string]any{"label": map[string]any{"integrity": "trusted", "confidentiality": "internal", "tags": []string{}}}
	in["tool"].(map[string]any)["risk"] = "low" // the registry cannot lower the bundle's tier
	d := decide(t, e, in)
	if d.Effect != EffectRequireApproval {
		t.Fatalf("got %+v", d)
	}
}

func hashIsFramed(t *testing.T) {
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

func compileRejectsBannedBuiltins(t *testing.T) {
	y, _ := loadRepoBundle(t)
	for _, call := range []string{`http.send({"method": "get", "url": "http://x"})`, `net.lookup_ip_addr("x.test")`, `opa.runtime()`, `rand.intn("a", 3)`, `uuid.rfc4122("a")`} {
		src := "package warden.toolcall\n\ndecision := {\"effect\": \"allow\", \"reasons\": []} if { x := " + call + "; x }\n"
		if _, err := Compile(y, map[string][]byte{"x.rego": []byte(src)}); err == nil {
			t.Errorf("%s accepted", call)
		}
	}
}

func compileRequiresDecisionRule(t *testing.T) {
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

func compileValidatesSchema(t *testing.T) {
	y, r := loadRepoBundle(t)
	base := string(y)
	bad := map[string]string{
		"string amount":                 strings.Replace(base, "max_amount_without_approval: 5000", `max_amount_without_approval: "0"`, 1),
		"negative amount":               strings.Replace(base, "max_amount_without_approval: 5000", "max_amount_without_approval: -1", 1),
		"unknown constraint":            strings.Replace(base, "to_domains:", "to_domainz:", 1),
		"high always":                   strings.Replace(base, "high: when_untrusted_in_sink", "high: always", 1),
		"critical not always":           strings.Replace(base, "critical: always", "critical: when_untrusted_in_sink", 1),
		"string flag":                   strings.Replace(base, "external_mail_allowed_with_approval: true", `external_mail_allowed_with_approval: "true"`, 1),
		"bad critical sink mode":        strings.Replace(base, "critical_untrusted_sink: approval", "critical_untrusted_sink: maybe", 1),
		"unknown tier":                  strings.Replace(base, "  low:\n", "  trivial:\n", 1),
		"tool in two tiers":             strings.Replace(base, "    - mail.send_email\n", "    - mail.send_email\n    - banking.schedule_transfer\n", 1),
		"empty allowlist":               strings.Replace(base, "constraints:\n", "constraints:\n  pyexec.run:\n    url_allowlist: []\n", 1),
		"tool_groups not a map":         strings.Replace(base, "tool_groups:\n  hr.lookup_employee: [group:hr, group:leadership]", "tool_groups: [hr.lookup_employee]", 1),
		"tool_groups empty":             strings.Replace(base, "[group:hr, group:leadership]", "[]", 1),
		"tool_groups not a group":       strings.Replace(base, "[group:hr, group:leadership]", "[hr]", 1),
		"tool_groups unknown tool":      strings.Replace(base, "  hr.lookup_employee: [group:hr", "  hr.lookup_employe: [group:hr", 1),
		"resource_groups not a map":     strings.Replace(base, "resource_groups:\n  slack.read_channel:", "resource_groups:\n  - slack.read_channel:", 1),
		"resource_groups unknown tool":  strings.Replace(base, "  slack.read_channel:\n    arg: channel", "  slack.read_channels:\n    arg: channel", 1),
		"resource_groups unknown arg":   strings.Replace(base, "arg: channel", "arg: chan", 1),
		"resource_groups a person":      strings.Replace(base, "general: [group:all-staff]", "general: [maya]", 1),
		"resource_groups empty list":    strings.Replace(base, "general: [group:all-staff]", "general: []", 1),
		"resource_groups no items":      strings.Replace(base, "    items:\n      general: [group:all-staff]\n      random: [group:all-staff]\n      infra: [group:engineering, group:platform, group:security]\n      engineering: [group:engineering]\n      finance: [group:finance]\n      hr: [group:hr]\n      sales: [group:sales]\n      support: [group:support]\n      leadership: [group:leadership]\n      approvals: [group:security, group:leadership]\n", "", 1),
		"resource_groups strip not str": strings.Replace(base, `strip_leading: "#"`, "strip_leading: 1", 1),
		"resource_groups unknown key":   strings.Replace(base, "arg: channel", "arg: channel\n    extra: 1", 1),
		"confirm not a list":            strings.Replace(base, "confirm: [banking.schedule_transfer]", "confirm: banking.schedule_transfer", 1),
		"confirm empty":                 strings.Replace(base, "confirm: [banking.schedule_transfer]", "confirm: []", 1),
		"confirm unknown tool":          strings.Replace(base, "confirm: [banking.schedule_transfer]", "confirm: [banking.schedule_transfe]", 1),
		"payments not a list":           strings.Replace(base, "payments: [banking.schedule_transfer]", "payments: {banking.schedule_transfer: true}", 1),
		"payments unknown tool":         strings.Replace(base, "payments: [banking.schedule_transfer]", "payments: [banking.pay]", 1),
		"org not list":                  strings.Replace(base, "internal_domains: [acme.test]", "internal_domains: acme.test", 1),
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

func decideWrongTypeInputIsNeverAllow(t *testing.T) {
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
