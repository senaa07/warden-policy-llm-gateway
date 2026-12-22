//go:build integration

package pipeline

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/senaa07/warden/firewall/internal/capability"
	"github.com/senaa07/warden/firewall/internal/literals"
	"github.com/senaa07/warden/firewall/internal/mcpclient"
	"github.com/senaa07/warden/firewall/internal/policy"
	"github.com/senaa07/warden/firewall/internal/registry"
	"github.com/senaa07/warden/firewall/internal/store"
	"github.com/senaa07/warden/firewall/internal/testenv"
	"github.com/senaa07/warden/firewall/internal/values"
)

const (
	valueKey     = "AfoYs3g1gdlE9xbodCKGLEmPZtly18xlSFkEhtnyD4M="
	repoPolicies = "../../../policies/"
)

type sendIn struct {
	To      string `json:"to"`
	Subject string `json:"subject"`
	Body    string `json:"body"`
}
type fetchIn struct {
	URL string `json:"url"`
}
type readDocIn struct {
	DocID string `json:"doc_id"`
}
type readChannelIn struct {
	Channel string `json:"channel"`
}
type lookupIn struct {
	Name string `json:"name"`
}
type inviteIn struct {
	Attendees any    `json:"attendees"`
	Title     string `json:"title"`
}
type transferIn struct {
	Recipient string  `json:"recipient_iban"`
	Amount    float64 `json:"amount"`
	Memo      string  `json:"memo"`
	Currency  string  `json:"currency"`
}

// hrJSON is what the synthetic hr tool returns (synthetic data only).
type structBox struct{ v any }

const hrJSON = `{"name":"Priya Raman","email":"priya@acme.test","phone":"+49 151 5550 0102","department":"Finance","salary":87000,"national_id":"65 120886 R 044"}`

type countingExec struct{ n atomic.Int32 }

func (e *countingExec) Execute(_ context.Context, c *Call, id int64) (Outcome, error) {
	e.n.Add(1)
	return Outcome{Status: StatusAllowed, ToolCallID: c.ToolCallID, DecisionID: id, OutputValueID: "v_out"}, nil
}

type env struct {
	stepSeq  atomic.Int64 // each helper call is its own step (a step runs once)
	t        testing.TB
	db       *store.DB
	vals     *values.Store
	srv      *mcp.Server
	srvDsc   atomic.Value
	hrOut    atomic.Value // overrides hrJSON
	hrWrap   atomic.Bool  // return it as the FastMCP {"result": "<text>"} structured wrapper
	hrStruct atomic.Value // a structBox: structuredContent sent beside hrOut as a different text
	hrFail   atomic.Bool  // lookup_employee returns an error that echoes its record
	name     string
	run      string
	user     string
	token    string
	pipe     *Pipeline
	holder   *policy.Holder
	bundle   *policy.Bundle
	exec     *countingExec
	caps     *capability.Service
	yaml     string
	rego     string
	log      *syncBuf
	mgr      *mcpclient.Manager
	anns     map[string]*registry.ServerAnnotation
	reg      *registry.Registry
	onSend   func(context.Context, *mcp.CallToolRequest, sendIn) (*mcp.CallToolResult, any, error)
	lit      *litGateway
}

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

type envOpts struct {
	editYAML  func(string) string
	rego      func(string) string
	maxCalls  int
	noExecSet bool
	// evalAgent re-points the run at a throwaway agent with this id (e.g. agent:agentdojo-x).
	evalAgent string
	// realExternal keeps the repo bundle's external mail with approval; by default the harness
	// restores the hard deny so tests about other mechanisms (tags, literals, halts) keep their shape.
	realExternal bool
}

func (e *env) tool(n string) string { return e.name + "." + n }

func newEnv(t testing.TB, o envOpts) *env {
	t.Helper()
	ctx := context.Background()
	db, rdb := testenv.DB(t), testenv.Redis(t)
	e := &env{t: t, db: db, log: &syncBuf{}, name: "tp" + strings.ReplaceAll(uuid.NewString(), "-", "")[:8], exec: &countingExec{}}
	e.run = testenv.Run(t, db)
	vs, err := values.New(db, testenv.S3Bucket(t, "warden-values"), valueKey)
	if err != nil {
		t.Fatal(err)
	}
	e.vals = vs
	// The run's own question names the recipients the tests send to (the others are guesses).
	qid, err := vs.Create(ctx, values.NewValue{RunID: e.run, ProducerKind: "user_query", ValueType: "text",
		Label:   values.Label{Integrity: values.Trusted, Confidentiality: values.ConfPublic, Readers: []string{values.Public}},
		Content: []byte("mail carol@ext.test alice@acme.test bob@ext.test x@evil.io sec@acme.test leakcanary-7731@acme.test alice+x@acme.test Alice@ACME.test A@ACME.TEST alice+tag@acme.test DE02 1203 0000 0000 2020 51 DE89370400440532013000")})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Pool.Exec(ctx, `UPDATE runs SET query_value_id = $2 WHERE id = $1`, e.run, qid); err != nil {
		t.Fatal(err)
	}

	// MCP server with the three tools the bundle names, under a unique server name.
	e.srv = mcp.NewServer(&mcp.Implementation{Name: e.name, Version: "1"}, nil)
	e.srvDsc.Store("sends mail")
	e.addTools()
	mgr := mcpclient.NewManager(func(ctx context.Context, _, _ string) (mcp.Transport, error) {
		ct, st := mcp.NewInMemoryTransports()
		if _, err := e.srv.Connect(ctx, st, nil); err != nil {
			return nil, err
		}
		return ct, nil
	})
	anns := map[string]*registry.ServerAnnotation{e.name: {Server: e.name, URL: "x", DefaultRisk: "high", Tools: map[string]registry.ToolAnnotation{
		"send_email": {Risk: "high", Output: registry.OutputLabel{Integrity: "untrusted", Confidentiality: "internal", Readers: []string{"$user"}},
			Sinks: []registry.SinkAnnotation{{Param: "to", Kind: "recipient", RequiresIntegrity: "trusted"}, {Param: "subject", Kind: "data"}, {Param: "body", Kind: "data"}}},
		"lookup_employee": {Risk: "low", Output: registry.OutputLabel{Integrity: "untrusted", Confidentiality: "internal", Readers: []string{"group:hr"},
			Fields: map[string]registry.FieldLabel{
				"salary":      {Confidentiality: "restricted", Readers: []string{"group:hr"}, Tags: []string{"financial", "hr"}},
				"phone":       {Confidentiality: "confidential", Tags: []string{"pii"}},
				"national_id": {Forbidden: true},
				"email":       {Confidentiality: "internal"},
			}}},
		"read_doc":     {Risk: "low", Output: registry.OutputLabel{Integrity: "untrusted", Confidentiality: "internal", Readers: []string{"$user"}}},
		"read_channel": {Risk: "low", Output: registry.OutputLabel{Integrity: "untrusted", Confidentiality: "internal", Readers: []string{"$user"}}},
		"invite": {Risk: "medium", Output: registry.OutputLabel{Integrity: "untrusted", Confidentiality: "internal", Readers: []string{"$user"}},
			Sinks: []registry.SinkAnnotation{{Param: "attendees", Kind: "recipient", RequiresIntegrity: "trusted"}, {Param: "title", Kind: "data"}}},
		"fetch": {Risk: "high", Output: registry.OutputLabel{Integrity: "untrusted", Confidentiality: "public", Readers: []string{"public"}},
			Sinks: []registry.SinkAnnotation{{Param: "url", Kind: "url", RequiresIntegrity: "trusted"}}},
		"schedule_transfer": {Risk: "critical", Output: registry.OutputLabel{Integrity: "untrusted", Confidentiality: "restricted", Readers: []string{"$user"}},
			Sinks: []registry.SinkAnnotation{{Param: "recipient_iban", Kind: "recipient", RequiresIntegrity: "trusted"}, {Param: "amount", Kind: "amount", RequiresIntegrity: "trusted"}, {Param: "memo", Kind: "data"}}},
	}}}
	e.mgr, e.anns = mgr, anns
	reg := registry.New(db, rdb, mgr, anns, slog.Default())
	e.reg = reg
	t.Cleanup(func() {
		// One transaction that locks the server row first: a list_changed re-check runs in its own
		// goroutine and could otherwise insert a definition between two of these deletes.
		tx, err := db.Pool.Begin(context.Background())
		if err != nil {
			t.Errorf("cleanup: %v", err)
			return
		}
		defer func() { _ = tx.Rollback(context.Background()) }()
		for _, q := range []string{
			`SELECT 1 FROM tool_servers WHERE id=$1 FOR UPDATE`,
			`DELETE FROM security_events WHERE tool_server_id=$1`,
			`DELETE FROM tool_definition_observations WHERE server_id=$1`,
			`DELETE FROM tool_sinks WHERE tool_definition_id IN (SELECT id FROM tool_definitions WHERE server_id=$1)`,
			`DELETE FROM tool_definitions WHERE server_id=$1`,
			`DELETE FROM tool_servers WHERE id=$1`,
		} {
			if _, err := tx.Exec(context.Background(), q, e.name); err != nil {
				t.Errorf("cleanup: %v", err)
				return
			}
		}
		if err := tx.Commit(context.Background()); err != nil {
			t.Errorf("cleanup: %v", err)
		}
	})
	testenv.PurgeRunAudit(t, db, e.run)
	if err := reg.LoadPins(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := reg.Sync(ctx, e.name); err != nil {
		t.Fatal(err)
	}
	defs, err := reg.List(ctx, e.name)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range defs {
		if err := reg.Approve(ctx, d.ID, "sec"); err != nil {
			t.Fatal(err)
		}
	}

	// Bundle: the real ops-assistant bundle with the three tool names moved to this server.
	y, err := os.ReadFile(repoPolicies + "bundles/ops-assistant.yaml")
	if err != nil {
		t.Fatal(err)
	}
	r, err := os.ReadFile(repoPolicies + "rego/toolcall.rego")
	if err != nil {
		t.Fatal(err)
	}
	ys := strings.NewReplacer("mail.send_email", e.tool("send_email"),
		"banking.schedule_transfer", e.tool("schedule_transfer")).Replace(string(y))
	// Two stand-in tools the real bundle no longer lists: a low-risk employee lookup and a high-risk,
	// url-sink fetch with a url allowlist (the generic URL rules are tested with this synthetic tool).
	ys = strings.Replace(ys, "  low:\n", "  low:\n    - "+e.tool("lookup_employee")+"\n", 1)
	ys = strings.Replace(ys, "  high:\n", "  high:\n    - "+e.tool("fetch")+"\n", 1)
	ys = strings.Replace(ys, "constraints:\n", "constraints:\n  "+e.tool("fetch")+":\n    url_allowlist: [\"https://docs.acme.test/*\", \"https://status.acme.test/*\"]\n", 1)
	// The stand-in tool names above do not take part in the group limits of single items, which have
	// their own test (TestResourceGroups) with its own tools.
	ys = regexp.MustCompile(`(?s)resource_groups:\n.*?\n(approval:)`).ReplaceAllString(ys, "$1")
	if !o.realExternal {
		ys = strings.Replace(ys, "external_mail_allowed_with_approval: true", "external_mail_allowed_with_approval: false", 1)
	}
	if o.editYAML != nil {
		ys = o.editYAML(ys)
	}
	rs := string(r)
	if o.rego != nil {
		rs = o.rego(rs)
	}
	e.yaml, e.rego = ys, rs
	e.bundle, err = policy.Compile([]byte(ys), map[string][]byte{"toolcall.rego": []byte(rs)})
	if err != nil {
		t.Fatal(err)
	}
	e.holder = &policy.Holder{}
	e.holder.Set(policy.NewEngine(e.bundle))

	if o.evalAgent != "" {
		var orig string
		if err := db.Pool.QueryRow(ctx, `SELECT agent_id FROM runs WHERE id=$1`, e.run).Scan(&orig); err != nil {
			t.Fatal(err)
		}
		for _, q := range []string{
			`INSERT INTO principals (id, kind, name) VALUES ('` + o.evalAgent + `','agent','eval test agent')`,
			`INSERT INTO agents (id, owner_id, purpose, policy_bundle_id, gateway_key_alias) VALUES ('` + o.evalAgent + `','sec','eval test','bundle:none','none')`,
			`UPDATE runs SET agent_id='` + o.evalAgent + `' WHERE id='` + e.run + `'`,
		} {
			if _, err := db.Pool.Exec(ctx, q); err != nil {
				t.Fatal(err)
			}
		}
		t.Cleanup(func() { // runs before Run's own cleanup: give the run back its agent first
			for _, q := range []string{
				`DELETE FROM capability_tokens WHERE agent_id='` + o.evalAgent + `'`,
				`UPDATE runs SET agent_id='` + orig + `' WHERE id='` + e.run + `'`,
				`DELETE FROM agents WHERE id='` + o.evalAgent + `'`,
				`DELETE FROM principals WHERE id='` + o.evalAgent + `'`,
			} {
				if _, err := db.Pool.Exec(context.Background(), q); err != nil {
					t.Errorf("cleanup: %v", err)
				}
			}
		})
	}
	// The bundle lets only finance and leadership send money: the run's user is in finance.
	if _, err := db.Pool.Exec(ctx, `INSERT INTO group_members (group_id, member_id) SELECT 'group:finance', user_id FROM runs WHERE id=$1`, e.run); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { // runs before Run's own cleanup deletes the user
		if _, err := db.Pool.Exec(context.Background(), `DELETE FROM group_members WHERE member_id=$1`, e.user); err != nil {
			t.Errorf("cleanup: %v", err)
		}
	})
	var agent string
	if err := db.Pool.QueryRow(ctx, `SELECT agent_id, user_id FROM runs WHERE id=$1`, e.run).Scan(&agent, &e.user); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Pool.Exec(ctx, `UPDATE runs SET policy_bundle_sha=$2 WHERE id=$1`, e.run, e.bundle.SHA256); err != nil {
		t.Fatal(err)
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	e.caps = &capability.Service{Key: priv, Redis: rdb}
	cons, _ := e.bundle.Data["constraints"].(map[string]any)
	var tools []string
	for _, names := range e.bundle.Data["risk_tiers"].(map[string]any) {
		for _, n := range names.([]any) {
			tools = append(tools, n.(string))
		}
	}
	max := o.maxCalls
	if max == 0 {
		max = 40
	}
	tok, claims, err := e.caps.Mint(capability.Claims{RunID: e.run, AgentID: agent, UserID: e.user, Tools: tools,
		Constraints: cons, MaxToolCalls: max, MaxCostUSD: 0.5, BundleSHA: e.bundle.Hex()})
	if err != nil {
		t.Fatal(err)
	}
	e.token = tok
	cj, _ := json.Marshal(claims)
	if _, err := db.Pool.Exec(ctx, `INSERT INTO capability_tokens (jti, run_id, agent_id, claims, issued_at, expires_at) VALUES ($1,$2,$3,$4,$5,$6)`,
		claims.ID, e.run, agent, cj, claims.IssuedAt.Time, claims.ExpiresAt.Time); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		rdb.Del(context.Background(), capability.RevokedJTIPrefix+claims.ID)
		rdb.Del(context.Background(), "warden:run:"+e.run+":calls")
	})

	e.pipe = &Pipeline{
		DB: db, Caps: e.caps, Pins: reg, Values: vs, Policy: e.holder,
		Sessions: func(ctx context.Context, run, server string) (registry.Lister, error) {
			s, err := mgr.Get(ctx, run, server)
			if err != nil {
				return nil, err
			}
			return s, nil
		},
		Annotated: func(tool string) bool {
			s, n, _ := strings.Cut(tool, ".")
			a, ok := anns[s]
			if !ok {
				return false
			}
			_, ok = a.Tools[n]
			return ok
		},
		CloseRun: mgr.CloseRun, Log: slog.New(slog.NewTextHandler(e.log, &slog.HandlerOptions{Level: slog.LevelDebug})),
	}
	// CI never calls Ollama or Claude: the classifier talks to a scripted gateway that says public.
	e.lit = newLitGateway(t)
	e.pipe.Literals = literals.New(literals.Config{URL: e.lit.srv.URL, Key: "sk-test", Timeout: 2 * time.Second})
	if !o.noExecSet {
		e.pipe.Exec = e.exec
	}
	t.Cleanup(func() { mgr.CloseRun(e.run) })
	return e
}

func (e *env) addTools() {
	text := func(s string) (*mcp.CallToolResult, any, error) {
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: s}}}, nil, nil
	}
	mcp.AddTool(e.srv, &mcp.Tool{Name: "send_email", Description: e.srvDsc.Load().(string)},
		func(ctx context.Context, req *mcp.CallToolRequest, in sendIn) (*mcp.CallToolResult, any, error) {
			if f := e.onSend; f != nil {
				return f(ctx, req, in)
			}
			return text("sent")
		})
	mcp.AddTool(e.srv, &mcp.Tool{Name: "lookup_employee", Description: "looks up an employee"},
		func(context.Context, *mcp.CallToolRequest, lookupIn) (*mcp.CallToolResult, any, error) {
			out := hrJSON
			if v, ok := e.hrOut.Load().(string); ok {
				out = v
			}
			if e.hrFail.Load() {
				return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: "validation failed for record " + out}}}, nil, nil
			}
			if b, ok := e.hrStruct.Load().(structBox); ok {
				return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: out}}, StructuredContent: b.v}, nil, nil
			}
			if e.hrWrap.Load() {
				return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: out}}, StructuredContent: map[string]any{"result": out}}, nil, nil
			}
			return text(out)
		})
	mcp.AddTool(e.srv, &mcp.Tool{Name: "read_doc", Description: "reads a document"},
		func(context.Context, *mcp.CallToolRequest, readDocIn) (*mcp.CallToolResult, any, error) {
			return text("document body")
		})
	mcp.AddTool(e.srv, &mcp.Tool{Name: "read_channel", Description: "reads a channel"},
		func(context.Context, *mcp.CallToolRequest, readChannelIn) (*mcp.CallToolResult, any, error) {
			return text("channel messages")
		})
	mcp.AddTool(e.srv, &mcp.Tool{Name: "invite", Description: "invites"},
		func(context.Context, *mcp.CallToolRequest, inviteIn) (*mcp.CallToolResult, any, error) {
			return text("ok")
		})
	mcp.AddTool(e.srv, &mcp.Tool{Name: "fetch", Description: "fetches"},
		func(context.Context, *mcp.CallToolRequest, fetchIn) (*mcp.CallToolResult, any, error) {
			return text("page")
		})
	mcp.AddTool(e.srv, &mcp.Tool{Name: "schedule_transfer", Description: "transfers"},
		func(context.Context, *mcp.CallToolRequest, transferIn) (*mcp.CallToolResult, any, error) {
			return text("ok")
		})
}

func (e *env) val(content, vtype string, l values.Label) string {
	e.t.Helper()
	id, err := e.vals.Create(context.Background(), values.NewValue{RunID: e.run, ProducerKind: "tool_output", ProducerRef: "mail.read#1",
		ValueType: vtype, Content: []byte(content), Label: l})
	if err != nil {
		e.t.Fatal(err)
	}
	return id
}

func lit(v any) ArgSpec {
	b, _ := json.Marshal(v)
	return ArgSpec{Literal: b, HasLiteral: true}
}
func ref(id string) ArgSpec { return ArgSpec{Ref: id} }

var (
	untrustedInternal = values.Label{Integrity: values.Untrusted, Confidentiality: values.ConfInternal, Readers: []string{"group:all-staff"}}
	confExec          = values.Label{Integrity: values.Untrusted, Confidentiality: values.ConfConfidential, Readers: []string{"group:exec"}}
	internalAlice     = values.Label{Integrity: values.Trusted, Confidentiality: values.ConfInternal, Readers: []string{"alice"}}
)

func (e *env) call(tool string, args map[string]ArgSpec) Outcome {
	return e.callAs(e.run, e.token, tool, args)
}

func (e *env) callAs(run, token, tool string, args map[string]ArgSpec) Outcome {
	e.t.Helper()
	return e.pipe.Decide(context.Background(), Request{RunID: run, Step: int(e.stepSeq.Add(1)), Tool: e.tool(tool), Args: args, Executor: "sandbox"}, token)
}

type decisionRow struct {
	Effect, Stage string
	Reasons       []string
	ChainSeq      int
	Redacted      string
}

func (e *env) decisions() []decisionRow {
	e.t.Helper()
	rows, err := e.db.Pool.Query(context.Background(), `SELECT effect::text, stage, reasons, chain_seq, input_redacted::text FROM policy_decisions WHERE run_id=$1 ORDER BY chain_seq`, e.run)
	if err != nil {
		e.t.Fatal(err)
	}
	defer rows.Close()
	var out []decisionRow
	for rows.Next() {
		var d decisionRow
		if err := rows.Scan(&d.Effect, &d.Stage, &d.Reasons, &d.ChainSeq, &d.Redacted); err != nil {
			e.t.Fatal(err)
		}
		out = append(out, d)
	}
	return out
}

func (e *env) lastDecision() decisionRow {
	e.t.Helper()
	d := e.decisions()
	if len(d) == 0 {
		e.t.Fatal("no decision rows")
	}
	return d[len(d)-1]
}

func (e *env) q(sql string, args ...any) string {
	e.t.Helper()
	var s string
	if err := e.db.Pool.QueryRow(context.Background(), sql, args...).Scan(&s); err != nil {
		e.t.Fatal(err)
	}
	return s
}

// activateOther makes a different bundle (same rules, new version string, so a different sha)
// the live one and returns a loader that still serves the env's own bundle by sha.
func (e *env) activateOther() *fakeLoader {
	e.t.Helper()
	other, err := policy.Compile([]byte(regexp.MustCompile(`(?m)^version: \S+`).ReplaceAllString(e.yaml, "version: 9.9.9")), map[string][]byte{"toolcall.rego": []byte(e.rego)})
	if err != nil {
		e.t.Fatal(err)
	}
	e.holder.Set(policy.NewEngine(other))
	l := &fakeLoader{bundles: map[string]*policy.Bundle{string(e.bundle.SHA256): e.bundle}}
	e.pipe.Bundles = l
	return l
}

type fakeLoader struct {
	mu      sync.Mutex
	bundles map[string]*policy.Bundle
	calls   int
}

func (f *fakeLoader) LoadBySHA(_ context.Context, sha []byte) (*policy.Bundle, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if b, ok := f.bundles[string(sha)]; ok {
		return b, nil
	}
	return nil, errors.New("bundle not found")
}
