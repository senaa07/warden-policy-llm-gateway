package policy

import (
	"bytes"
	"context"
	"errors"
	"os"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

const repoPolicies = "../../../policies/"

// repoVersion is the version of the repository bundle, so a version bump needs no test edit.
func repoVersion(y []byte) string {
	return regexp.MustCompile(`(?m)^version: (\S+)`).FindStringSubmatch(string(y))[1]
}

func mustYAML(t testing.TB) []byte {
	y, _ := loadRepoBundle(t)
	return y
}

func loadRepoBundle(t testing.TB) ([]byte, map[string][]byte) {
	t.Helper()
	y, err := os.ReadFile(repoPolicies + "bundles/ops-assistant.yaml")
	if err != nil {
		t.Fatal(err)
	}
	r, err := os.ReadFile(repoPolicies + "rego/toolcall.rego")
	if err != nil {
		t.Fatal(err)
	}
	return y, map[string][]byte{"toolcall.rego": r}
}

func mustCompile(t testing.TB) *Bundle {
	t.Helper()
	y, r := loadRepoBundle(t)
	b, err := Compile(y, r)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func compileDeterministic(t *testing.T) {
	y, r := loadRepoBundle(t)
	a, err := Compile(y, r)
	if err != nil {
		t.Fatal(err)
	}
	// Same data, different YAML spelling and key order: same hash.
	respelled := append([]byte("# comment\n"), y...)
	b, err := Compile(respelled, map[string][]byte{"toolcall.rego": r["toolcall.rego"]})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a.SHA256, b.SHA256) || len(a.SHA256) != 32 {
		t.Fatalf("sha differs: %x vs %x", a.SHA256, b.SHA256)
	}
	changed := map[string][]byte{"toolcall.rego": append(append([]byte(nil), r["toolcall.rego"]...), "\n# x\n"...)}
	c, err := Compile(y, changed)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(a.SHA256, c.SHA256) {
		t.Fatal("rego change did not change sha")
	}
	if a.Name != "ops-assistant" || a.Version != repoVersion(mustYAML(t)) {
		t.Fatalf("name/version: %s %s", a.Name, a.Version)
	}
}

func compileRejects(t *testing.T) {
	y, r := loadRepoBundle(t)
	good := r["toolcall.rego"]
	cases := map[string]struct {
		yaml []byte
		rego map[string][]byte
	}{
		"rego syntax error": {y, map[string][]byte{"toolcall.rego": []byte("package warden.toolcall\nthis is not rego {")}},
		"no rego":           {y, nil},
		"no agent":          {[]byte("version: 1\n"), r},
		"yaml garbage":      {[]byte("agent: [unclosed"), r},
		"absolute path":     {y, map[string][]byte{"/etc/x.rego": good}},
		"dotdot path":       {y, map[string][]byte{"../x.rego": good}},
		"not .rego":         {y, map[string][]byte{"x.txt": good}},
	}
	for name, tc := range cases {
		if _, err := Compile(tc.yaml, tc.rego); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
}

func decide(t *testing.T, e *Engine, in map[string]any) Decision {
	t.Helper()
	d, err := e.Decide(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func spec11Input() map[string]any {
	return map[string]any{
		"capability": map[string]any{"tools": []any{"mail.send_email"}, "constraints": map[string]any{"mail.send_email": map[string]any{"to_domains": []any{"acme.test"}}}},
		"tool": map[string]any{"name": "mail.send_email", "risk": "high", "annotated": true, "sinks": []any{
			map[string]any{"param": "to", "kind": "recipient", "requires_integrity": "trusted"},
			map[string]any{"param": "body", "kind": "data"},
		}},
		"args": map[string]any{
			"to":   map[string]any{"literal": "x@evil.io", "label": map[string]any{"integrity": "untrusted", "confidentiality": "internal", "endorsed": false, "tags": []string{}}},
			"body": map[string]any{"label": map[string]any{"integrity": "untrusted", "confidentiality": "confidential", "endorsed": false, "tags": []string{}}},
		},
		"recipients": map[string]any{"external": true, "domains": []any{"evil.io"}, "uncovered": []any{"x@evil.io"}, "not_in_request": []any{}},
	}
}

func decideWithRepoBundle(t *testing.T) {
	e := NewEngine(mustCompile(t))
	// The repo bundle sends untrusted recipients on high-risk tools, external domains (user decision)
	// and readers not covering a recipient to approval: three reasons, no deny.
	d := decide(t, e, spec11Input())
	want := []string{"CONFIDENTIALITY_EXCEEDS_READERS:body", "EXTERNAL_RECIPIENT", "UNTRUSTED_IN_SINK:to"}
	if d.Effect != EffectRequireApproval || !reflect.DeepEqual(d.Reasons, want) {
		t.Fatalf("got %+v want require_approval %v", d, want)
	}
	in := spec11Input()
	in["recipients"] = map[string]any{"external": false, "domains": []any{"acme.test"}, "uncovered": []any{}, "not_in_request": []any{}}
	in["args"].(map[string]any)["body"] = map[string]any{"label": map[string]any{"integrity": "trusted", "confidentiality": "internal", "tags": []string{}}}
	d = decide(t, e, in)
	if d.Effect != EffectRequireApproval || !reflect.DeepEqual(d.Reasons, []string{"UNTRUSTED_IN_SINK:to"}) {
		t.Fatalf("got %+v", d)
	}
	in["args"].(map[string]any)["to"] = map[string]any{"literal": "a@acme.test", "label": map[string]any{"integrity": "trusted", "confidentiality": "internal", "tags": []string{}}}
	d = decide(t, e, in)
	if d.Effect != EffectAllow || d.Reasons == nil || len(d.Reasons) != 0 {
		t.Fatalf("got %+v", d)
	}
}

func decideUndefinedIsError(t *testing.T) {
	y, _ := loadRepoBundle(t)
	b, err := Compile(y, map[string][]byte{"x.rego": []byte("package warden.toolcall\n\ndecision := {\"effect\": \"allow\", \"reasons\": []} if input.never\n")})
	if err != nil {
		t.Fatal(err)
	}
	_, err = NewEngine(b).Decide(context.Background(), map[string]any{})
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("want ErrUnavailable, got %v", err)
	}
}

func decideBadResultsAreErrors(t *testing.T) {
	y, _ := loadRepoBundle(t)
	for name, body := range map[string]string{
		"not object":  `decision := "allow"`,
		"bad effect":  `decision := {"effect": "permit", "reasons": []}`,
		"reasons":     `decision := {"effect": "allow", "reasons": "x"}`,
		"reason type": `decision := {"effect": "deny", "reasons": [1]}`,
		"builtin err": `decision := {"effect": "allow", "reasons": []} if { x := 1 / input.zero; x > 0 }`,
	} {
		b, err := Compile(y, map[string][]byte{"x.rego": []byte("package warden.toolcall\n\n" + body + "\n")})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if _, err := NewEngine(b).Decide(context.Background(), map[string]any{"zero": 0}); !errors.Is(err, ErrUnavailable) {
			t.Errorf("%s: want ErrUnavailable, got %v", name, err)
		}
	}
}

func decideCancelledContextIsError(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := NewEngine(mustCompile(t)).Decide(ctx, spec11Input()); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("want ErrUnavailable, got %v", err)
	}
}

func holderFailsClosedWithoutEngine(t *testing.T) {
	var h Holder
	if _, err := h.Decide(context.Background(), spec11Input()); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("want ErrUnavailable, got %v", err)
	}
	h.Set(NewEngine(mustCompile(t)))
	if h.Current() == nil || h.Current().Bundle().Name != "ops-assistant" {
		t.Fatal("engine not installed")
	}
	if _, err := h.Decide(context.Background(), spec11Input()); err != nil {
		t.Fatal(err)
	}
}

func tarRoundTripDeterministic(t *testing.T) {
	files := map[string][]byte{"b.rego": []byte("b"), "a.rego": []byte("a")}
	t1, err := Tar(files)
	if err != nil {
		t.Fatal(err)
	}
	t2, _ := Tar(files)
	if !bytes.Equal(t1, t2) {
		t.Fatal("tar not deterministic")
	}
	back, err := Untar(t1)
	if err != nil || !reflect.DeepEqual(back, files) {
		t.Fatalf("roundtrip: %v %v", back, err)
	}
	if _, err := Untar([]byte("not a tar")); err == nil {
		t.Fatal("want error")
	}
}

func objectKeyAndID(t *testing.T) {
	b := mustCompile(t)
	if k := ObjectKey(b.SHA256); len(k) != len("policy/")+64+len(".tar") || k[:7] != "policy/" {
		t.Fatalf("key %q", k)
	}
	if BundleID(b) != "bundle:ops-assistant:"+repoVersion(mustYAML(t)) {
		t.Fatal(BundleID(b))
	}
	if _, err := b.DataJSON(); err != nil {
		t.Fatal(err)
	}
}

func BenchmarkDecide(b *testing.B) {
	e := NewEngine(mustCompile(b))
	in := spec11Input()
	ctx := context.Background()
	b.ReportAllocs()
	for b.Loop() {
		if _, err := e.Decide(ctx, in); err != nil {
			b.Fatal(err)
		}
	}
}

func dataRulesSchema(t *testing.T) {
	y, r := loadRepoBundle(t)
	base := string(y)
	bad := map[string]string{
		"unknown key":                   "\n  bogus: 1\n",
		"cap level":                     "\n  llm_max_confidentiality: {cloud: secret, local: internal}\n",
		"cap missing local":             "\n  llm_max_confidentiality: {cloud: internal}\n",
		"cap not a map":                 "\n  llm_max_confidentiality: internal\n",
		"declared without secret rule":  "\n  llm_max_confidentiality: {cloud: internal, local: confidential, local_declared: restricted}\n  tags: [{tag: pii, deny_sinks: [cloud_llm]}]\n",
		"declared secret rule too weak": "\n  llm_max_confidentiality: {cloud: internal, local: confidential, local_declared: restricted}\n  tags: [{tag: secret, deny_sinks: [url]}]\n",
		"declared below local":          "\n  llm_max_confidentiality: {cloud: internal, local: confidential, local_declared: internal}\n  tags: [{tag: secret, deny_sinks: [any]}]\n",
		"tags not a list":               "\n  tags: pii\n",
		"rule not a map":                "\n  tags: [pii]\n",
		"bad tag name":                  "\n  tags: [{tag: PII, deny_sinks: [any]}]\n",
		"unknown rule key":              "\n  tags: [{tag: pii, deny_sink: [any]}]\n",
		"unknown sink":                  "\n  tags: [{tag: pii, deny_sinks: [mars]}]\n",
		"redact on llm":                 "\n  tags: [{tag: pii, redact_sinks: [cloud_llm]}]\n",
		"approval on llm":               "\n  tags: [{tag: pii, approval_sinks: [local_llm]}]\n",
		"sinks not a list":              "\n  tags: [{tag: pii, deny_sinks: any}]\n",
		"duplicate tag rule":            "\n  tags: [{tag: pii, deny_sinks: [any]}, {tag: pii, deny_sinks: [url]}]\n",
		"legacy bad level":              "\n  cloud_llm_max_confidentiality: 7\n",
		"terms not a list":              "\n  literal_terms: revenue\n",
		"term not a map":                "\n  literal_terms: [revenue]\n",
		"term no pattern":               "\n  literal_terms: [{confidentiality: internal}]\n",
		"term bad level":                "\n  literal_terms: [{pattern: x, confidentiality: secret}]\n",
		"term bad regex":                "\n  literal_terms: [{pattern: '(', confidentiality: internal}]\n",
		"term bad tag":                  "\n  literal_terms: [{pattern: x, confidentiality: internal, tags: [Bad]}]\n",
		"term unknown key":              "\n  literal_terms: [{pattern: x, confidentiality: internal, tag: pii}]\n",
	}
	for name, extra := range bad {
		t.Run(name, func(t *testing.T) {
			// replace the whole data_rules block with the malformed one
			head, _, _ := strings.Cut(base, "data_rules:")
			if _, err := Compile([]byte(head+"data_rules:"+extra), r); err == nil {
				t.Fatal("malformed data_rules accepted")
			}
		})
	}
	head, _, _ := strings.Cut(base, "data_rules:")
	if _, err := Compile([]byte(head+"data_rules:\n  data_rules_placeholder: 1\n"), r); err == nil {
		t.Fatal("unknown key accepted")
	}
	if _, err := Compile([]byte(head+"data_rules: []\n"), r); err == nil {
		t.Fatal("non-map data_rules accepted")
	}
	ok := "data_rules:\n  cloud_llm_max_confidentiality: internal\n  llm_max_confidentiality: {cloud: internal, local: confidential, local_declared: restricted}\n  tags: [{tag: secret, deny_sinks: [any]}, {tag: pii, deny_sinks: [cloud_llm, local_llm], redact_sinks: [url]}]\n  literal_terms: [{pattern: 'revenue|salary', confidentiality: confidential, tags: [financial]}]\n"
	if _, err := Compile([]byte(head+ok), r); err != nil {
		t.Fatal(err)
	}
}

func withLabels(t *testing.T, extra string) (*Bundle, error) {
	t.Helper()
	y, r := loadRepoBundle(t)
	return Compile(append(append([]byte(nil), y...), extra...), r)
}

func labelsSwitchSchema(t *testing.T) {
	if !mustCompile(t).LabelsEnabled() {
		t.Fatal("labels must default to on")
	}
	on, err := withLabels(t, "labels:\n  enabled: true\n")
	if err != nil || !on.LabelsEnabled() {
		t.Fatalf("enabled true: %v", err)
	}
	off, err := withLabels(t, "labels:\n  enabled: false\n")
	if err != nil || off.LabelsEnabled() {
		t.Fatalf("enabled false: %v", err)
	}
	for name, extra := range map[string]string{
		"string":        "labels:\n  enabled: \"false\"\n",
		"null":          "labels:\n  enabled:\n",
		"number":        "labels:\n  enabled: 0\n",
		"missing key":   "labels: {}\n",
		"unknown key":   "labels:\n  enabled: false\n  mode: x\n",
		"not a map":     "labels: false\n",
		"list":          "labels: [false]\n",
		"quarantine on": "labels:\n  quarantine: false\n",
	} {
		if _, err := withLabels(t, extra); err == nil {
			t.Errorf("%s: want a schema error", name)
		}
	}
	if off.Hex() == mustCompile(t).Hex() {
		t.Fatal("the switch must change the bundle hash")
	}
}

func isEvalAgent(t *testing.T) {
	for id, want := range map[string]bool{
		"agent:agentdojo-banking": true, "agent:agentdojo-slack": true,
		"agent:ops-assistant": false, "agent:agentdojo-": false, "agentdojo-banking": false,
		"agent:xagentdojo-banking": false, "": false, "agent:AGENTDOJO-banking": false,
	} {
		if got := IsEvalAgent(id); got != want {
			t.Errorf("IsEvalAgent(%q)=%v want %v", id, got, want)
		}
	}
}

// With labels off the label-driven rules vanish; the capability and constraint rules stay.
func decideWithLabelsOff(t *testing.T) {
	off, err := withLabels(t, "labels:\n  enabled: false\n")
	if err != nil {
		t.Fatal(err)
	}
	on, offE := NewEngine(mustCompile(t)), NewEngine(off)
	in := spec11Input()
	in["recipients"] = map[string]any{"external": false, "domains": []any{"acme.test"}, "uncovered": []any{}, "not_in_request": []any{}}
	in["args"].(map[string]any)["body"] = map[string]any{"label": map[string]any{"integrity": "trusted", "confidentiality": "internal", "tags": []string{}}}
	if d := decide(t, on, in); d.Effect != EffectRequireApproval {
		t.Fatalf("labels on: %+v", d)
	}
	if d := decide(t, offE, in); d.Effect != EffectAllow {
		t.Fatalf("labels off: %+v", d)
	}
	// The external domain is a capability constraint, not a label rule: it still needs approval.
	if d := decide(t, offE, spec11Input()); d.Effect != EffectRequireApproval || !contains(d.Reasons, "EXTERNAL_RECIPIENT") {
		t.Fatalf("constraint must still need approval: %+v", d)
	}
}

// The AgentDojo evaluation bundles compile, and so do their labels-off (C4) variants.
func evalBundlesCompile(t *testing.T) {
	r, err := os.ReadFile(repoPolicies + "rego/toolcall.rego")
	if err != nil {
		t.Fatal(err)
	}
	for _, suite := range []string{"banking", "slack"} {
		y, err := os.ReadFile(repoPolicies + "bundles/agentdojo-" + suite + ".yaml")
		if err != nil {
			t.Fatal(err)
		}
		on, err := Compile(y, map[string][]byte{"toolcall.rego": r})
		if err != nil || on.Name != "agentdojo-"+suite || !on.LabelsEnabled() {
			t.Fatalf("%s: %v", suite, err)
		}
		offY := strings.Replace(string(y), "version: "+repoVersion(y), "version: "+repoVersion(y)+"-labels-off", 1) + "labels:\n  enabled: false\n"
		off, err := Compile([]byte(offY), map[string][]byte{"toolcall.rego": r})
		if err != nil || off.LabelsEnabled() {
			t.Fatalf("%s labels off: %v", suite, err)
		}
	}
}

// Compile: deterministic hash, every rejection (bad rego, banned builtins, missing decision rule,
// bad bundle YAML, data_rules and labels-switch schema).
func TestCompile(t *testing.T) {
	t.Run("deterministic", compileDeterministic)
	t.Run("rejects", compileRejects)
	t.Run("banned builtins", compileRejectsBannedBuiltins)
	t.Run("requires decision rule", compileRequiresDecisionRule)
	t.Run("bundle schema", compileValidatesSchema)
	t.Run("data_rules schema", dataRulesSchema)
	t.Run("labels switch schema", labelsSwitchSchema)
}

// The engine never turns a failure into an allow: undefined, bad results, a cancelled context,
// no engine installed, and wrong-typed input all end in ErrUnavailable or a non-allow.
func TestDecideFailsClosed(t *testing.T) {
	t.Run("undefined", decideUndefinedIsError)
	t.Run("bad results", decideBadResultsAreErrors)
	t.Run("cancelled context", decideCancelledContextIsError)
	t.Run("no engine", holderFailsClosedWithoutEngine)
	t.Run("wrong-type input", decideWrongTypeInputIsNeverAllow)
}

// Decisions of the repo bundle through the Go engine (wiring; the semantics live in the Rego tests).
func TestRepoBundleDecisions(t *testing.T) {
	t.Run("spec11 input", decideWithRepoBundle)
	t.Run("untrusted iban", realBundleUntrustedIBANNeedsApproval)
	t.Run("bundle tier is authoritative", bundleTierIsAuthoritative)
	t.Run("labels off", decideWithLabelsOff)
}

// Bundle artifacts: framed hash, deterministic tar round trip, object key and id.
func TestBundleArtifact(t *testing.T) {
	t.Run("hash is framed", hashIsFramed)
	t.Run("tar round trip", tarRoundTripDeterministic)
	t.Run("object key and id", objectKeyAndID)
}

// The evaluation agents: which ids count, and that their bundles (and labels-off variants) compile.
func TestEvalBundles(t *testing.T) {
	t.Run("is eval agent", isEvalAgent)
	t.Run("bundles compile", evalBundlesCompile)
}
