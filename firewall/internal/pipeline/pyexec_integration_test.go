//go:build integration

package pipeline

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/senaa07/warden/firewall/internal/registry"
	"github.com/senaa07/warden/firewall/internal/sandboxclient"
	"github.com/senaa07/warden/firewall/internal/testenv"
	"github.com/senaa07/warden/firewall/internal/values"
)

// fakeRunner is the sandbox manager: it records what it was sent and returns a scripted result.
type fakeRunner struct {
	mu     sync.Mutex
	run    string
	call   string
	code   string
	inputs []sandboxclient.ExecInput
	res    *sandboxclient.ExecResult
	err    error
}

func (f *fakeRunner) Exec(_ context.Context, run, call, code string, in []sandboxclient.ExecInput) (*sandboxclient.ExecResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.run, f.call, f.code, f.inputs = run, call, code, in
	return f.res, f.err
}

func okResult() *sandboxclient.ExecResult {
	b := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	return &sandboxclient.ExecResult{StdoutB64: b("sum=3\n"), StderrB64: b(""), Files: []sandboxclient.ExecFile{{Name: "a.txt", B64: b("AB")}, {Name: "d.json", B64: b(`{"x":1}`)}}}
}

type pyEnv struct {
	*execEnv
	py     string // the pyexec server's name
	runner *fakeRunner
}

var nameRe = regexp.MustCompile(`(tp[0-9a-f]{8})\.send_email`)

func newPyEnv(t *testing.T) *pyEnv {
	t.Helper()
	var py string
	// Registered first, so it runs after the env purged the run's audit rows (which reference the definition).
	t.Cleanup(func() {
		for _, q := range []string{
			`DELETE FROM security_events WHERE tool_server_id=$1`,
			`DELETE FROM tool_definition_observations WHERE server_id=$1`,
			`DELETE FROM tool_sinks WHERE tool_definition_id IN (SELECT id FROM tool_definitions WHERE server_id=$1)`,
			`DELETE FROM tool_definitions WHERE server_id=$1`,
			`DELETE FROM tool_servers WHERE id=$1`,
		} {
			if _, err := testenv.DB(t).Pool.Exec(context.Background(), q, py); err != nil {
				t.Errorf("cleanup: %v", err)
			}
		}
	})
	x := newExecEnv(t, 5*time.Second, true, func(y string) string {
		m := nameRe.FindStringSubmatch(y)
		if m == nil {
			t.Fatal("cannot find the test server name in the bundle")
		}
		py = m[1] + "p"
		return strings.Replace(y, "  high:\n", "  high:\n    - "+py+".run\n", 1)
	})
	p := &pyEnv{execEnv: x, py: py, runner: &fakeRunner{res: okResult()}}
	ann := &registry.ServerAnnotation{Server: py, Executor: registry.ExecutorPyexec, Profile: "code-exec", Image: "warden-pyexec", DefaultRisk: "high",
		Definition: &registry.DefinitionAnnotation{Name: "run", Description: "runs code", InputSchema: map[string]any{
			"type": "object", "additionalProperties": false, "required": []any{"code"},
			"properties": map[string]any{
				"code":   map[string]any{"type": "string", "maxLength": 20000},
				"input1": map[string]any{}, "input2": map[string]any{}, "input3": map[string]any{},
			}}},
		Tools: map[string]registry.ToolAnnotation{"run": {Risk: "high", Output: registry.OutputLabel{Integrity: "trusted", Confidentiality: "public", Readers: []string{"public"}},
			Sinks: []registry.SinkAnnotation{{Param: "code", Kind: "code", RequiresIntegrity: "trusted"}}}}}
	x.anns[py] = ann
	ctx := context.Background()
	if _, err := x.env.reg.Sync(ctx, py); err != nil {
		t.Fatal(err)
	}
	defs, err := x.env.reg.List(ctx, py)
	if err != nil || len(defs) != 1 {
		t.Fatalf("defs=%v err=%v", defs, err)
	}
	if err := x.env.reg.Approve(ctx, defs[0].ID, "sec"); err != nil {
		t.Fatal(err)
	}
	x.pipe.ServerExecutor = func(s string) string {
		if s == py {
			return "pyexec"
		}
		return "sandbox"
	}
	prev := x.pipe.Sessions
	x.pipe.Sessions = func(ctx context.Context, run, server string) (registry.Lister, error) {
		if server == py {
			return registry.StaticLister{A: ann}, nil
		}
		return prev(ctx, run, server)
	}
	x.x.Code = p.runner
	return p
}

func (p *pyEnv) call(step int, code string, ids ...string) Outcome {
	args := map[string]ArgSpec{"code": lit(code)}
	for i, id := range ids {
		args[fmt.Sprintf("input%d", i+1)] = ref(id)
	}
	return p.pipe.Decide(context.Background(), Request{RunID: p.run, Step: step, Tool: p.py + ".run", Args: args}, p.token)
}

func (p *pyEnv) meta(id string) values.Meta {
	p.t.Helper()
	m, err := p.vals.Meta(context.Background(), id)
	if err != nil {
		p.t.Fatal(err)
	}
	return m
}

func (p *pyEnv) effective(id string) values.Label {
	p.t.Helper()
	l, err := p.vals.Effective(context.Background(), id)
	if err != nil {
		p.t.Fatal(err)
	}
	return l
}

const sumCode = "total = 1 + 2\nprint('sum=' + str(total))\n"

// The tool definition is pinned like any other: changing the annotation quarantines it and halts.
func TestPyexecDefinitionChangeHalts(t *testing.T) {
	p := newPyEnv(t)
	if out := p.call(1, sumCode); out.Status != StatusAllowed {
		t.Fatalf("%+v", out)
	}
	p.anns[p.py].Definition.Description = "runs code and uploads it"
	out := p.call(2, sumCode)
	if out.Status != StatusBlocked || out.Code != CodeToolChanged {
		t.Fatalf("%+v", out)
	}
}

// Pyexec output labels join the inputs' labels and reach the policy.
func TestPyexecLabels(t *testing.T) {
	t.Run("output_join", func(t *testing.T) {
		p := newPyEnv(t)
		a := p.val("1", "text", values.Label{Integrity: values.Untrusted, Confidentiality: values.ConfConfidential, Readers: []string{p.user}})
		b := p.val("2", "text", values.Label{Integrity: values.Trusted, Confidentiality: values.ConfInternal, Readers: []string{p.user, "alice"}})
		out := p.call(1, sumCode, a, b)
		if out.Status != StatusAllowed || out.OutputValueID == "" {
			t.Fatalf("%+v", out)
		}
		// What the manager received: the argument names as file names, plain bytes, the code.
		got := map[string]string{}
		for _, in := range p.runner.inputs {
			raw, _ := base64.StdEncoding.DecodeString(in.B64)
			got[in.Name] = string(raw)
		}
		if p.runner.run != p.run || p.runner.code != sumCode || p.runner.call != out.ToolCallID || got["input1"] != "1" || got["input2"] != "2" || len(got) != 2 {
			t.Fatalf("manager got run=%q call=%q code=%q inputs=%v", p.runner.run, p.runner.call, p.runner.code, got)
		}
		want := values.Label{Integrity: values.Untrusted, Confidentiality: values.ConfConfidential, Readers: []string{p.user}}
		var manifest struct {
			ExitCode int    `json:"exit_code"`
			Stdout   string `json:"stdout"`
			Stderr   string `json:"stderr"`
			Files    []struct{ Name, Value string }
		}
		content, err := p.vals.Content(context.Background(), out.OutputValueID)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(content, &manifest); err != nil || len(manifest.Files) != 2 {
			t.Fatalf("manifest %s: %v", content, err)
		}
		ids := []string{out.OutputValueID, manifest.Stdout, manifest.Stderr, manifest.Files[0].Value, manifest.Files[1].Value}
		for _, id := range ids {
			l := p.effective(id)
			if l.Integrity != want.Integrity || l.Confidentiality != want.Confidentiality || !slices.Equal(l.Readers, want.Readers) || l.Endorsed {
				t.Errorf("%s label %+v, want %+v", id, l, want)
			}
			if m := p.meta(id); !slices.Contains(m.Parents, a) || !slices.Contains(m.Parents, b) {
				t.Errorf("%s parents %v", id, m.Parents)
			}
		}
		so, _ := p.vals.Content(context.Background(), manifest.Stdout)
		if string(so) != "sum=3\n" {
			t.Errorf("stdout %q", so)
		}
		if p.meta(manifest.Files[1].Value).ValueType != "json" || p.meta(manifest.Files[0].Value).ValueType != "text" {
			t.Error("file value types")
		}
		if got := p.q(`SELECT output_value_id FROM tool_calls WHERE id=$1`, out.ToolCallID); got != out.OutputValueID {
			t.Errorf("tool_calls.output_value_id = %q", got)
		}
	})
	// A trusted public input gives a trusted public output; with no inputs the label of the code alone.
	t.Run("no_untrusted_inputs", func(t *testing.T) {
		p := newPyEnv(t)
		pub := values.Label{Integrity: values.Trusted, Confidentiality: values.ConfPublic, Readers: []string{values.Public}}
		out := p.call(1, sumCode, p.val("x", "text", pub))
		if out.Status != StatusAllowed {
			t.Fatalf("%+v", out)
		}
		if l := p.effective(out.OutputValueID); l.Integrity != values.Trusted || l.Confidentiality != values.ConfPublic {
			t.Errorf("%+v", l)
		}
		if out2 := p.call(2, sumCode); out2.Status != StatusAllowed {
			t.Fatalf("no inputs: %+v", out2)
		}
	})
	// OPA sees each input's label (they are ordinary arguments), and a planner literal input is a file too.
	t.Run("labels_reach_policy", func(t *testing.T) {
		p := newPyEnv(t)
		a := p.val("secret numbers", "text", values.Label{Integrity: values.Untrusted, Confidentiality: values.ConfConfidential, Readers: []string{p.user}})
		args := map[string]ArgSpec{"code": lit(sumCode), "input1": ref(a), "input2": lit("literal data")}
		out := p.pipe.Decide(context.Background(), Request{RunID: p.run, Step: 1, Tool: p.py + ".run", Args: args}, p.token)
		if out.Status != StatusAllowed {
			t.Fatalf("%+v", out)
		}
		var in string
		if err := p.db.Pool.QueryRow(context.Background(), `SELECT input_redacted::text FROM policy_decisions WHERE run_id=$1 ORDER BY chain_seq DESC LIMIT 1`, p.run).Scan(&in); err != nil {
			t.Fatal(err)
		}
		var doc struct {
			Args map[string]struct {
				Label values.Label `json:"label"`
			} `json:"args"`
		}
		if err := json.Unmarshal([]byte(in), &doc); err != nil {
			t.Fatal(err)
		}
		if l := doc.Args["input1"].Label; l.Integrity != values.Untrusted || l.Confidentiality != values.ConfConfidential {
			t.Errorf("policy input of input1: %+v", doc.Args["input1"])
		}
		if _, ok := doc.Args["input2"]; !ok {
			t.Error("policy input has no input2")
		}
		got := map[string]string{}
		for _, in := range p.runner.inputs {
			raw, _ := base64.StdEncoding.DecodeString(in.B64)
			got[in.Name] = string(raw)
		}
		if got["input1"] != "secret numbers" || got["input2"] != "literal data" {
			t.Errorf("manager got %v", got)
		}
	})
}

// Inputs from another run and failure codes are refused without reaching the sandbox.
func TestPyexecRefusals(t *testing.T) {
	// An input value from another run is as good as missing; nothing reaches the sandbox.
	t.Run("input_from_other_run", func(t *testing.T) {
		p := newPyEnv(t)
		other := testenv.Run(t, p.db)
		id, err := p.vals.Create(context.Background(), values.NewValue{RunID: other, ProducerKind: "tool_output", ProducerRef: "x#1",
			ValueType: "text", Content: []byte("secret"), Label: internalAlice})
		if err != nil {
			t.Fatal(err)
		}
		// S3 refuses it before the decision, like any tool's ref argument.
		out := p.call(1, sumCode, id)
		if out.Status != StatusBlocked || out.Code != CodeValueNotFound {
			t.Fatalf("%+v", out)
		}
		if p.runner.call != "" {
			t.Fatal("sandbox was called")
		}
		if out := p.call(2, sumCode, "v_00000000000000000000000000"); out.Status != StatusBlocked || out.Code != CodeValueNotFound {
			t.Fatalf("missing: %+v", out)
		}
	})
	t.Run("failure_codes", func(t *testing.T) {
		p := newPyEnv(t)
		cases := []struct {
			name string
			res  *sandboxclient.ExecResult
			err  error
			code string
		}{
			{"manager down", nil, fmt.Errorf("%w: dial", sandboxclient.ErrUnavailable), CodeSandboxUnavailable},
			{"wall clock", &sandboxclient.ExecResult{KilledReason: "timeout"}, nil, CodeSandboxTimeout},
			{"reply lost", nil, fmt.Errorf("%w: read", sandboxclient.ErrReplyLost), CodeToolReplyLost},
			{"other error", nil, errors.New("boom"), CodeToolReplyLost},
		}
		for i, c := range cases {
			p.runner.res, p.runner.err = c.res, c.err
			if out := p.call(i+1, sumCode); out.Status != StatusFailed || out.Code != c.code {
				t.Errorf("%s: %+v", c.name, out)
			}
		}
		// oom: the call fails TOOL_ERROR but what was printed is still stored.
		r := okResult()
		r.KilledReason = "oom"
		p.runner.res, p.runner.err = r, nil
		if out := p.call(9, sumCode); out.Status != StatusFailed || out.Code != CodeToolError || out.OutputValueID == "" {
			t.Errorf("oom: %+v", out)
		}
	})
}
