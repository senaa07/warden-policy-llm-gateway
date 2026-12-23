//go:build integration

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/senaa07/warden/firewall/internal/approvals"
	"github.com/senaa07/warden/firewall/internal/audit"
	"github.com/senaa07/warden/firewall/internal/auth"
	"github.com/senaa07/warden/firewall/internal/capability"
	"github.com/senaa07/warden/firewall/internal/pipeline"
	"github.com/senaa07/warden/firewall/internal/registry"
	"github.com/senaa07/warden/firewall/internal/store"
	"github.com/senaa07/warden/firewall/internal/testenv"
	"github.com/senaa07/warden/firewall/internal/values"
)

type closeRecorder struct{ runs []string }

func (c *closeRecorder) CloseRun(id string) { c.runs = append(c.runs, id) }

type runsEnv struct {
	db               *store.DB
	run, agent, user string
	mux              *http.ServeMux
	rt               *capability.Runs
	closed           *closeRecorder
	caller           *string
	vs               *values.Store
}

func newRunsEnv(t *testing.T) *runsEnv {
	t.Helper()
	db, rdb := testenv.DB(t), testenv.Redis(t)
	run := testenv.Run(t, db)
	testenv.PurgeRunAudit(t, db, run) // reissue writes a (append-only) audit record
	ctx := context.Background()
	var agent, user string
	if err := db.Pool.QueryRow(ctx, `SELECT agent_id, user_id FROM runs WHERE id=$1`, run).Scan(&agent, &user); err != nil {
		t.Fatal(err)
	}
	// A bundle row for this run: tools from risk_tiers, limits and constraints as in ops-assistant.
	sha := []byte("sha-" + run)
	data := `{"agent":"t","risk_tiers":{"low":["weather.get_forecast"],"high":["mail.send_email"]},
		"limits":{"max_tool_calls_per_run":40,"max_cost_usd_per_run":0.5},
		"constraints":{"mail.send_email":{"to_domains":["acme.test"]}}}`
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO policy_bundles (id, name, version, status, rego_uri, data_json, sha256, created_by) VALUES ($1,$2,'1','draft','x',$3,$4,'sec')`, []any{"bundle:" + run, run, data, sha}},
		{`UPDATE runs SET policy_bundle_sha=$2 WHERE id=$1`, []any{run, sha}},
		{`UPDATE agents SET policy_bundle_id=$2 WHERE id=$1`, []any{agent, "bundle:" + run}},
	} {
		if _, err := db.Pool.Exec(ctx, q.sql, q.args...); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		for _, q := range []struct {
			sql string
			arg string
		}{
			{`DELETE FROM security_events WHERE details->>'agent_id'=$1`, agent},
			{`DELETE FROM capability_tokens WHERE run_id=$1`, run},
			{`UPDATE agents SET policy_bundle_id='bundle:none' WHERE id=$1`, agent},
			{`DELETE FROM policy_bundles WHERE id='bundle:'||$1::text`, run},
		} {
			if _, err := db.Pool.Exec(context.Background(), q.sql, q.arg); err != nil {
				t.Errorf("cleanup: %v", err)
			}
		}
		rdb.SRem(context.Background(), capability.RevokedAgents, agent)
		rdb.Del(context.Background(), "warden:run:"+run+":calls")
	})
	vs, err := values.New(db, testenv.S3Bucket(t, "warden-values"), "AfoYs3g1gdlE9xbodCKGLEmPZtly18xlSFkEhtnyD4M=")
	if err != nil {
		t.Fatal(err)
	}
	key, err := capability.ParseKey("ry5yrOo3Lh1iXwSSnhOZzy85lWTbb1NgfNx3p3RveBQ=")
	if err != nil {
		t.Fatal(err)
	}
	closed := &closeRecorder{}
	rt := &capability.Runs{Service: &capability.Service{Key: key, Redis: rdb}, DB: db, Values: vs, Sessions: closed}
	a := &RunsAPI{Admin: &ToolsAdmin{Reg: registry.New(db, rdb, nil, nil, nil), DB: db}, Runs: rt, Steps: fakeSteps{}}
	caller := "api"
	mux := http.NewServeMux()
	a.Register(mux, func(h http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			h.ServeHTTP(w, r.WithContext(auth.WithCaller(r.Context(), caller)))
		})
	})
	return &runsEnv{db: db, run: run, agent: agent, user: user, mux: mux, rt: rt, closed: closed, caller: &caller, vs: vs}
}

func (e *runsEnv) post(path, principal string, body any) *httptest.ResponseRecorder {
	b, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(b))
	if principal != "" {
		req.Header.Set(PrincipalHeader, principal)
	}
	rec := httptest.NewRecorder()
	e.mux.ServeHTTP(rec, req)
	return rec
}

func (e *runsEnv) tokenRows(t *testing.T, where string) int {
	t.Helper()
	var n int
	if err := e.db.Pool.QueryRow(context.Background(), `SELECT count(*) FROM capability_tokens WHERE run_id=$1 `+where, e.run).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func errCode(rec *httptest.ResponseRecorder) string {
	var e struct{ Code string }
	_ = json.Unmarshal(rec.Body.Bytes(), &e)
	return e.Code
}

// Start is refused for a missing, mismatched, suspended, ended or bundle-changed run and leaves no token.
func TestRunStart(t *testing.T) {
	t.Run("rejections", func(t *testing.T) {
		e := newRunsEnv(t)
		ok := map[string]string{"agent_id": e.agent, "user_id": e.user, "query": "hello"}
		with := func(k, v string) map[string]string {
			m := map[string]string{}
			for kk, vv := range ok {
				m[kk] = vv
			}
			m[k] = v
			return m
		}
		for name, tc := range map[string]struct {
			path string
			body map[string]string
			want int
			code string
		}{
			"missing run": {"/v1/runs/run_nope/start", ok, 404, "RUN_NOT_FOUND"},
			"wrong user":  {"/v1/runs/" + e.run + "/start", with("user_id", "alice"), 409, "RUN_MISMATCH"},
			"wrong agent": {"/v1/runs/" + e.run + "/start", with("agent_id", "agent:other"), 409, "RUN_MISMATCH"},
			"empty query": {"/v1/runs/" + e.run + "/start", with("query", ""), 400, "BAD_REQUEST"},
		} {
			rec := e.post(tc.path, "", tc.body)
			if rec.Code != tc.want || errCode(rec) != tc.code {
				t.Errorf("%s: %d %s", name, rec.Code, rec.Body)
			}
		}
		if _, err := e.db.Pool.Exec(context.Background(), `UPDATE agents SET suspended_at=now() WHERE id=$1`, e.agent); err != nil {
			t.Fatal(err)
		}
		if rec := e.post("/v1/runs/"+e.run+"/start", "", ok); rec.Code != 403 || errCode(rec) != "AGENT_SUSPENDED" {
			t.Errorf("suspended: %d %s", rec.Code, rec.Body)
		}
		if _, err := e.db.Pool.Exec(context.Background(), `UPDATE agents SET suspended_at=NULL WHERE id=$1`, e.agent); err != nil {
			t.Fatal(err)
		}
		if _, err := e.db.Pool.Exec(context.Background(), `UPDATE runs SET status='completed' WHERE id=$1`, e.run); err != nil {
			t.Fatal(err)
		}
		if rec := e.post("/v1/runs/"+e.run+"/start", "", ok); rec.Code != 409 || errCode(rec) != "RUN_NOT_RUNNING" {
			t.Errorf("not running: %d %s", rec.Code, rec.Body)
		}
		*e.caller = "cli"
		if rec := e.post("/v1/runs/"+e.run+"/start", "", ok); rec.Code != 403 {
			t.Errorf("non-api: %d", rec.Code)
		}
		if n := e.tokenRows(t, ""); n != 0 {
			t.Fatalf("%d token rows after rejected starts", n)
		}
		var qv *string
		if err := e.db.Pool.QueryRow(context.Background(), `SELECT query_value_id FROM runs WHERE id=$1`, e.run).Scan(&qv); err != nil || qv != nil {
			t.Fatalf("query value linked after rejection: %v %v", qv, err)
		}
	})

	t.Run("bundle changed", func(t *testing.T) {
		e := newRunsEnv(t)
		ctx := context.Background()
		// Point the agent at a different (newly activated) bundle: the run's pinned sha no longer matches.
		if _, err := e.db.Pool.Exec(ctx, `UPDATE agents SET policy_bundle_id='bundle:none' WHERE id=$1`, e.agent); err != nil {
			t.Fatal(err)
		}
		rec := e.post("/v1/runs/"+e.run+"/start", "", map[string]string{"agent_id": e.agent, "user_id": e.user, "query": "q"})
		if rec.Code != 409 || errCode(rec) != "BUNDLE_CHANGED" {
			t.Fatalf("start: %d %s", rec.Code, rec.Body)
		}
		if n := e.tokenRows(t, ""); n != 0 {
			t.Fatalf("%d token rows", n)
		}
	})
}

// Start mints the one live token, End and the kill switch revoke it, and an ended run cannot start.
func TestRunEndAndKillSwitch(t *testing.T) {
	t.Run("start, end and kill switch", func(t *testing.T) {
		e := newRunsEnv(t)
		ctx := context.Background()
		rec := e.post("/v1/runs/"+e.run+"/start", "", map[string]string{"agent_id": e.agent, "user_id": e.user, "query": "list my unread mail"})
		if rec.Code != http.StatusCreated {
			t.Fatalf("start: %d %s", rec.Code, rec.Body)
		}
		var res capability.StartResult
		if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
			t.Fatal(err)
		}
		c, err := e.rt.Verify(ctx, res.Capability, e.run)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(c.Tools, []string{"mail.send_email", "weather.get_forecast"}) || c.MaxToolCalls != 40 || c.MaxCostUSD != 0.5 ||
			c.UserID != e.user || c.AgentID != e.agent || c.BundleSHA == "" || c.Constraints["mail.send_email"] == nil {
			t.Fatalf("claims %+v", c)
		}
		if time := c.ExpiresAt.Sub(c.IssuedAt.Time); time != capability.TTL {
			t.Fatalf("ttl %v", time)
		}
		m, err := e.vs.Meta(ctx, res.QueryValueID)
		if err != nil {
			t.Fatal(err)
		}
		if m.ProducerKind != "user_query" || m.Label.Integrity != values.Trusted || m.Label.Confidentiality != values.ConfInternal ||
			!slices.Equal(m.Label.Readers, []string{e.user}) {
			t.Fatalf("query value %+v", m)
		}
		var linked string
		if err := e.db.Pool.QueryRow(ctx, `SELECT query_value_id FROM runs WHERE id=$1`, e.run).Scan(&linked); err != nil || linked != res.QueryValueID {
			t.Fatalf("runs.query_value_id %q %v", linked, err)
		}
		if rec := e.post("/v1/runs/"+e.run+"/start", "", map[string]string{"agent_id": e.agent, "user_id": e.user, "query": "again"}); rec.Code != 409 || errCode(rec) != "RUN_ALREADY_STARTED" {
			t.Fatalf("second start: %d %s", rec.Code, rec.Body)
		}

		// Kill switch: admin only, then the very next verify fails.
		path := "/admin/agents/" + e.agent + "/revoke"
		if rec := e.post(path, "alice", nil); rec.Code != 403 {
			t.Fatalf("non-admin revoke: %d", rec.Code)
		}
		if rec := e.post(path, "", nil); rec.Code != 403 {
			t.Fatalf("anonymous revoke: %d", rec.Code)
		}
		if rec := e.post("/admin/agents/agent:nope/revoke", "sec", nil); rec.Code != 404 {
			t.Fatalf("unknown agent: %d", rec.Code)
		}
		if rec := e.post(path, "sec", nil); rec.Code != 200 {
			t.Fatalf("revoke: %d %s", rec.Code, rec.Body)
		}
		_, err = e.rt.Verify(ctx, res.Capability, e.run)
		if capability.CodeOf(err) != capability.CodeRevoked {
			t.Fatalf("after kill switch: %v", err)
		}
		if !slices.Contains(e.closed.runs, e.run) {
			t.Fatal("MCP sessions not closed")
		}
		var suspended bool
		var reason string
		var events int
		if err := e.db.Pool.QueryRow(ctx, `SELECT suspended_at IS NOT NULL FROM agents WHERE id=$1`, e.agent).Scan(&suspended); err != nil || !suspended {
			t.Fatalf("agent not suspended: %v", err)
		}
		if err := e.db.Pool.QueryRow(ctx, `SELECT revoked_reason FROM capability_tokens WHERE run_id=$1`, e.run).Scan(&reason); err != nil || reason != "kill_switch" {
			t.Fatalf("reason %q %v", reason, err)
		}
		if err := e.db.Pool.QueryRow(ctx, `SELECT count(*) FROM security_events WHERE kind='kill_switch' AND details->>'agent_id'=$1`, e.agent).Scan(&events); err != nil || events != 1 {
			t.Fatalf("events %d %v", events, err)
		}
		// Suspended agents cannot start new runs.
		if rec := e.post("/v1/runs/"+e.run+"/start", "", map[string]string{"agent_id": e.agent, "user_id": e.user, "query": "x"}); rec.Code != 403 {
			t.Fatalf("start after kill: %d", rec.Code)
		}

		// A Redis that lost the kill-switch entry gets it back from the database (startup re-sync).
		if err := e.rt.Redis.SRem(ctx, capability.RevokedAgents, e.agent).Err(); err != nil {
			t.Fatal(err)
		}
		if n, err := e.rt.ResyncRevoked(ctx); err != nil || n < 1 {
			t.Fatalf("resync: %d %v", n, err)
		}
		if in, err := e.rt.Redis.SIsMember(ctx, capability.RevokedAgents, e.agent).Result(); err != nil || !in {
			t.Fatalf("resync did not restore the revoked entry: %v %v", in, err)
		}
		// The periodic watcher repairs it while running (a Redis flush after startup).
		if err := e.rt.Redis.SRem(ctx, capability.RevokedAgents, e.agent).Err(); err != nil {
			t.Fatal(err)
		}
		wctx, stopWatch := context.WithCancel(ctx)
		go e.rt.WatchRevoked(wctx, 20*time.Millisecond, slog.Default())
		deadline := time.Now().Add(5 * time.Second)
		for {
			in, err := e.rt.Redis.SIsMember(ctx, capability.RevokedAgents, e.agent).Result()
			if err == nil && in {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("watcher did not repair the revoked entry: %v %v", in, err)
			}
			time.Sleep(10 * time.Millisecond)
		}
		stopWatch()
		// Restore: admin only, reason required, audited as a security event; old tokens stay refused.
		if in, err := e.rt.Redis.SIsMember(ctx, capability.RevokedAgents, e.agent).Result(); err != nil || !in {
			t.Fatalf("kill switch did not put the agent in the revoked set: %v %v", in, err)
		}
		rpath := "/admin/agents/" + e.agent + "/restore"
		if rec := e.post(rpath, "alice", map[string]string{"reason": "ok"}); rec.Code != 403 {
			t.Fatalf("non-admin restore: %d", rec.Code)
		}
		for _, body := range []map[string]string{{}, {"reason": "  "}, {"reason": strings.Repeat("x", 501)}} {
			if rec := e.post(rpath, "sec", body); rec.Code != 400 {
				t.Fatalf("restore with bad reason: %d", rec.Code)
			}
		}
		if rec := e.post("/admin/agents/agent:nope/restore", "sec", map[string]string{"reason": "ok"}); rec.Code != 404 {
			t.Fatalf("restore unknown agent: %d", rec.Code)
		}
		if rec := e.post(rpath, "sec", map[string]string{"reason": "false alarm"}); rec.Code != 200 {
			t.Fatalf("restore: %d %s", rec.Code, rec.Body)
		}
		var stillSuspended bool
		var by, why string
		if err := e.db.Pool.QueryRow(ctx, `SELECT suspended_at IS NOT NULL FROM agents WHERE id=$1`, e.agent).Scan(&stillSuspended); err != nil || stillSuspended {
			t.Fatalf("agent still suspended: %v", err)
		}
		if err := e.db.Pool.QueryRow(ctx, `SELECT details->>'by', details->>'reason' FROM security_events WHERE kind='agent_restored' AND details->>'agent_id'=$1`, e.agent).Scan(&by, &why); err != nil || by != "sec" || why != "false alarm" {
			t.Fatalf("restore event %q %q %v", by, why, err)
		}
		if _, err := e.rt.Verify(ctx, res.Capability, e.run); capability.CodeOf(err) != capability.CodeRevoked {
			t.Fatalf("old token after restore: %v", err)
		}
		// The Redis kill-switch entry is gone, and a NEW run of the agent starts and its token passes S1.
		if in, err := e.rt.Redis.SIsMember(ctx, capability.RevokedAgents, e.agent).Result(); err != nil || in {
			t.Fatalf("agent still in the revoked set after restore: %v %v", in, err)
		}
		run2 := e.run + "b"
		if _, err := e.db.Pool.Exec(ctx, `INSERT INTO runs (id, agent_id, user_id, policy_bundle_sha) SELECT $1, agent_id, user_id, policy_bundle_sha FROM runs WHERE id = $2`, run2, e.run); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			for _, q := range []string{
				`DELETE FROM capability_tokens WHERE run_id = $1`,
				`UPDATE runs SET query_value_id = NULL WHERE id = $1`,
				`DELETE FROM value_lineage WHERE child_id IN (SELECT id FROM "values" WHERE run_id = $1)`,
				`DELETE FROM "values" WHERE run_id = $1`,
				`DELETE FROM runs WHERE id = $1`,
			} {
				if _, err := e.db.Pool.Exec(context.Background(), q, run2); err != nil {
					t.Errorf("cleanup run2: %v", err)
				}
			}
		})
		rec = e.post("/v1/runs/"+run2+"/start", "", map[string]string{"agent_id": e.agent, "user_id": e.user, "query": "after restore"})
		if rec.Code != http.StatusCreated {
			t.Fatalf("start a new run after restore: %d %s", rec.Code, rec.Body)
		}
		var res2 capability.StartResult
		if err := json.Unmarshal(rec.Body.Bytes(), &res2); err != nil {
			t.Fatal(err)
		}
		if _, err := e.rt.Verify(ctx, res2.Capability, run2); err != nil {
			t.Fatalf("new token after restore: %v", err)
		}
		if _, err := e.rt.Verify(ctx, res.Capability, e.run); capability.CodeOf(err) != capability.CodeRevoked {
			t.Fatalf("old token after the new run started: %v", err)
		}
	})

	t.Run("end is idempotent and closes sessions", func(t *testing.T) {
		e := newRunsEnv(t)
		ctx := context.Background()
		rec := e.post("/v1/runs/"+e.run+"/start", "", map[string]string{"agent_id": e.agent, "user_id": e.user, "query": "q"})
		if rec.Code != http.StatusCreated {
			t.Fatalf("start: %d %s", rec.Code, rec.Body)
		}
		var res capability.StartResult
		if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
			t.Fatal(err)
		}
		if rec := e.post("/v1/runs/run_nope/end", "", nil); rec.Code != 404 {
			t.Fatalf("end missing: %d", rec.Code)
		}
		for i := 0; i < 2; i++ { // idempotent
			if rec := e.post("/v1/runs/"+e.run+"/end", "", nil); rec.Code != 200 {
				t.Fatalf("end: %d %s", rec.Code, rec.Body)
			}
		}
		if _, err := e.rt.Verify(ctx, res.Capability, e.run); capability.CodeOf(err) != capability.CodeRevoked {
			t.Fatalf("after end: %v", err)
		}
		if n := e.tokenRows(t, "AND revoked_reason='run_end'"); n != 1 {
			t.Fatalf("run_end rows %d", n)
		}
		if !slices.Contains(e.closed.runs, e.run) {
			t.Fatal("MCP sessions not closed")
		}
	})

	t.Run("start after end is refused", func(t *testing.T) {
		e := newRunsEnv(t)
		// End on a run that never started marks it ended; a later Start is 409 RUN_ENDED.
		if rec := e.post("/v1/runs/"+e.run+"/end", "", nil); rec.Code != 200 {
			t.Fatalf("end: %d %s", rec.Code, rec.Body)
		}
		rec := e.post("/v1/runs/"+e.run+"/start", "", map[string]string{"agent_id": e.agent, "user_id": e.user, "query": "q"})
		if rec.Code != 409 || errCode(rec) != "RUN_ENDED" {
			t.Fatalf("start after end: %d %s", rec.Code, rec.Body)
		}
		if n := e.tokenRows(t, ""); n != 0 {
			t.Fatalf("a token was minted for an ended run: %d", n)
		}
	})
}

// Start and the kill switch racing never leave a token that is live in the database or passes S1
// once the revoke call has returned.
func TestStartRevokeRace(t *testing.T) {
	for i := 0; i < 8; i++ {
		e := newRunsEnv(t)
		ctx := context.Background()
		var started capability.StartResult
		var startErr, revokeErr error
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			started, startErr = e.rt.Start(ctx, e.run, e.agent, e.user, "q")
		}()
		go func() {
			defer wg.Done()
			_, revokeErr = e.rt.RevokeAgent(ctx, e.agent, "sec", "")
		}()
		wg.Wait()
		if revokeErr != nil {
			t.Fatalf("revoke: %v", revokeErr)
		}
		if startErr != nil {
			if !errors.Is(startErr, capability.ErrAgentSuspended) {
				t.Fatalf("start: %v", startErr)
			}
			continue
		}
		if _, err := e.rt.Verify(ctx, started.Capability, e.run); capability.CodeOf(err) != capability.CodeRevoked {
			t.Fatalf("iteration %d: token passes S1 after revoke: %v", i, err)
		}
		if n := e.tokenRows(t, "AND revoked_at IS NULL"); n != 0 {
			t.Fatalf("iteration %d: %d live token rows after revoke", i, n)
		}
	}
}

func (e *runsEnv) start(t *testing.T) string {
	t.Helper()
	rec := e.post("/v1/runs/"+e.run+"/start", "", map[string]string{"agent_id": e.agent, "user_id": e.user, "query": "q"})
	if rec.Code != http.StatusCreated {
		t.Fatalf("start: %d %s", rec.Code, rec.Body)
	}
	var res capability.StartResult
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
		t.Fatal(err)
	}
	return res.Capability
}

func (e *runsEnv) reissue(caller string) *httptest.ResponseRecorder {
	*e.caller = caller
	defer func() { *e.caller = "api" }()
	return e.post("/v1/runs/"+e.run+"/reissue", "", map[string]string{"agent_id": e.agent, "user_id": e.user})
}

// Reissue mints a replacement capability for a parked run (api only), revokes the old one and
// bounds its expiry by the approval window.
func TestRunReissue(t *testing.T) {
	ctx := context.Background()
	t.Run("replaces the token and audits it", func(t *testing.T) {
		e := newRunsEnv(t)
		ctx := context.Background()
		old := e.start(t)
		seedApproval(t, e.db, e.run, "mail.send_email") // pending, parks the run in waiting_approval
		if rec := e.reissue("cli"); rec.Code != 403 || errCode(rec) != "FORBIDDEN" {
			t.Fatalf("cli reissue: %d %s", rec.Code, rec.Body)
		}
		rec := e.reissue("api")
		if rec.Code != 200 {
			t.Fatalf("reissue: %d %s", rec.Code, rec.Body)
		}
		var out struct{ Capability string }
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || out.Capability == "" || out.Capability == old {
			t.Fatalf("body %s %v", rec.Body, err)
		}
		c, err := e.rt.Verify(ctx, out.Capability, e.run)
		if err != nil || c.UserID != e.user || c.AgentID != e.agent || !slices.Equal(c.Tools, []string{"mail.send_email", "weather.get_forecast"}) {
			t.Fatalf("new token: %+v %v", c, err)
		}
		if _, err := e.rt.Verify(ctx, old, e.run); capability.CodeOf(err) != capability.CodeRevoked {
			t.Fatalf("old token still honored: %v", err)
		}
		if brk, err := (&audit.Log{DB: e.db}).Verify(ctx, e.run); err != nil || brk != nil {
			t.Fatalf("audit chain after the reissue record: %v %v", brk, err)
		}
		if live, all := e.tokenRows(t, "AND revoked_at IS NULL"), e.tokenRows(t, ""); live != 1 || all != 2 {
			t.Fatalf("tokens live=%d all=%d", live, all)
		}
		var reason string
		if err := e.db.Pool.QueryRow(ctx, `SELECT revoked_reason FROM capability_tokens WHERE run_id=$1 AND revoked_at IS NOT NULL`, e.run).Scan(&reason); err != nil || reason != "reissued" {
			t.Fatalf("reason %q %v", reason, err)
		}
		var n int
		var detail string
		if err := e.db.Pool.QueryRow(ctx, `SELECT count(*), coalesce(max(input_redacted::text),'') FROM policy_decisions WHERE run_id=$1 AND 'capability_reissued' = ANY(reasons)`, e.run).Scan(&n, &detail); err != nil || n != 1 {
			t.Fatalf("audit rows %d %v", n, err)
		}
		if !strings.Contains(detail, `"revoked_jtis": 1`) && !strings.Contains(detail, `"revoked_jtis":1`) || strings.Contains(detail, out.Capability) || !strings.Contains(detail, c.ID) {
			t.Fatalf("audit payload %s", detail)
		}
	})
	t.Run("expiry: pending: deadline plus use window, never beyond the TTL", func(t *testing.T) {
		e := newRunsEnv(t)
		e.start(t)
		seedApproval(t, e.db, e.run, "mail.send_email")
		var deadline time.Time
		if err := e.db.Pool.QueryRow(ctx, `UPDATE approvals SET expires_at = now() + interval '2 minutes' WHERE tool_call_id = 'tc_'||$1 RETURNING expires_at`, e.run).Scan(&deadline); err != nil {
			t.Fatal(err)
		}
		exp := e.reissueExp(t)
		if limit := deadline.Add(approvals.UseWindow); exp.After(limit.Add(time.Second)) || exp.Before(limit.Add(-time.Minute)) {
			t.Fatalf("exp %v, want about %v", exp, limit)
		}
	})
	t.Run("expiry: pending with a long deadline: the normal TTL", func(t *testing.T) {
		e := newRunsEnv(t)
		e.start(t)
		seedApproval(t, e.db, e.run, "mail.send_email")
		if exp := e.reissueExp(t); time.Until(exp) > capability.TTL+time.Second {
			t.Fatalf("exp %v beyond the TTL", exp)
		}
	})
	t.Run("expiry: approved and unused: the use deadline", func(t *testing.T) {
		e := newRunsEnv(t)
		e.start(t)
		seedApproval(t, e.db, e.run, "mail.send_email")
		var deadline time.Time
		if err := e.db.Pool.QueryRow(ctx, `UPDATE approvals SET status='approved', decided_by='sec', decided_at=now(), expires_at = now() + interval '3 minutes' WHERE tool_call_id = 'tc_'||$1 RETURNING expires_at`, e.run).Scan(&deadline); err != nil {
			t.Fatal(err)
		}
		if _, err := e.db.Pool.Exec(ctx, `UPDATE runs SET status='running' WHERE id=$1`, e.run); err != nil { // the firewall unparks a decided run
			t.Fatal(err)
		}
		if exp := e.reissueExp(t); exp.After(deadline.Add(time.Second)) {
			t.Fatalf("exp %v after the approval's use deadline %v", exp, deadline)
		}
	})
}

// Reissue refuses a run that is not parked, ended, killed (RUN_KILLED, even after the agent is
// restored), suspended, or whose bundle changed, and never replaces the token on a refusal.
func TestRunReissueRefusals(t *testing.T) {
	ctx := context.Background()
	t.Run("not started", func(t *testing.T) {
		e := newRunsEnv(t)
		if rec := e.reissue("api"); rec.Code != 409 || errCode(rec) != "RUN_NOT_RUNNING" {
			t.Fatalf("%d %s", rec.Code, rec.Body)
		}
	})
	t.Run("ended", func(t *testing.T) {
		e := newRunsEnv(t)
		e.start(t)
		if rec := e.post("/v1/runs/"+e.run+"/end", "", nil); rec.Code != 200 {
			t.Fatal(rec.Body)
		}
		if rec := e.reissue("api"); rec.Code != 409 || errCode(rec) != "RUN_ENDED" {
			t.Fatalf("%d %s", rec.Code, rec.Body)
		}
	})
	t.Run("suspended agent", func(t *testing.T) {
		e := newRunsEnv(t)
		e.start(t)
		// The revoke begins (and blocks on the agent row) before the run's start time is stamped:
		// its event must still count as after the run started (clock_timestamp, not tx start).
		lock, err := e.db.Pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = lock.Rollback(ctx) }()
		if _, err := lock.Exec(ctx, `SELECT 1 FROM agents WHERE id=$1 FOR UPDATE`, e.agent); err != nil {
			t.Fatal(err)
		}
		done := make(chan *httptest.ResponseRecorder, 1)
		go func() { done <- e.post("/admin/agents/"+e.agent+"/revoke", "sec", nil) }()
		time.Sleep(300 * time.Millisecond)
		if _, err := lock.Exec(ctx, `UPDATE runs SET started_at = clock_timestamp() WHERE id=$1`, e.run); err != nil {
			t.Fatal(err)
		}
		if err := lock.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		if rec := <-done; rec.Code != 200 {
			t.Fatal(rec.Body)
		}
		if rec := e.reissue("api"); rec.Code != 403 || errCode(rec) != "AGENT_SUSPENDED" {
			t.Fatalf("%d %s", rec.Code, rec.Body)
		}
		// restored: the run the kill switch stopped must not come back with a new capability
		if rec := e.post("/admin/agents/"+e.agent+"/restore", "sec", map[string]string{"reason": "ok"}); rec.Code != 200 {
			t.Fatal(rec.Body)
		}
		if rec := e.reissue("api"); rec.Code != 409 || errCode(rec) != "RUN_KILLED" {
			t.Fatalf("%d %s", rec.Code, rec.Body)
		}
	})
	t.Run("bundle changed", func(t *testing.T) {
		e := newRunsEnv(t)
		e.start(t)
		if _, err := e.db.Pool.Exec(ctx, `UPDATE agents SET policy_bundle_id='bundle:none' WHERE id=$1`, e.agent); err != nil {
			t.Fatal(err)
		}
		if rec := e.reissue("api"); rec.Code != 409 || errCode(rec) != "BUNDLE_CHANGED" {
			t.Fatalf("%d %s", rec.Code, rec.Body)
		}
		if n := e.tokenRows(t, "AND revoked_at IS NULL"); n != 1 {
			t.Fatalf("a refused reissue must keep the old token: %d live", n)
		}
	})
	t.Run("mismatch and unknown", func(t *testing.T) {
		e := newRunsEnv(t)
		e.start(t)
		rec := e.post("/v1/runs/"+e.run+"/reissue", "", map[string]string{"agent_id": e.agent, "user_id": "user:other"})
		if rec.Code != 409 || errCode(rec) != "RUN_MISMATCH" {
			t.Fatalf("%d %s", rec.Code, rec.Body)
		}
		rec = e.post("/v1/runs/run_nope/reissue", "", map[string]string{"agent_id": e.agent, "user_id": e.user})
		if rec.Code != 404 || errCode(rec) != "RUN_NOT_FOUND" {
			t.Fatalf("%d %s", rec.Code, rec.Body)
		}
	})
	t.Run("a running run with no approval is refused", func(t *testing.T) {
		e := newRunsEnv(t)
		e.start(t)
		if rec := e.reissue("api"); rec.Code != 409 || errCode(rec) != "RUN_NOT_RUNNING" {
			t.Fatalf("%d %s", rec.Code, rec.Body)
		}
		if n := e.tokenRows(t, "AND revoked_at IS NULL"); n != 1 {
			t.Fatalf("the refusal must keep the token: %d", n)
		}
	})
	t.Run("a live step allows a reissue of a running run", func(t *testing.T) {
		e := newRunsEnv(t)
		e.start(t)
		// the table comes from a migration; create it here when the test database predates it
		if _, err := e.db.Pool.Exec(ctx, `CREATE TABLE IF NOT EXISTS run_steps (run_id text NOT NULL REFERENCES runs(id), seq int NOT NULL, stage text NOT NULL,
			status text NOT NULL CHECK (status IN ('ready','working','done','dead')), attempts int NOT NULL DEFAULT 0, PRIMARY KEY (run_id, seq))`); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = e.db.Pool.Exec(ctx, `DELETE FROM run_steps WHERE run_id=$1`, e.run) })
		step := func(status string) {
			t.Helper()
			if _, err := e.db.Pool.Exec(ctx, `DELETE FROM run_steps WHERE run_id=$1`, e.run); err != nil {
				t.Fatal(err)
			}
			if _, err := e.db.Pool.Exec(ctx, `INSERT INTO run_steps (run_id, seq, stage, status) VALUES ($1, 1, 'control', $2)`, e.run, status); err != nil {
				t.Fatal(err)
			}
		}
		step("done") // finished steps do not count
		if rec := e.reissue("api"); rec.Code != 409 || errCode(rec) != "RUN_NOT_RUNNING" {
			t.Fatalf("done step: %d %s", rec.Code, rec.Body)
		}
		step("ready")
		if exp := e.reissueExp(t); time.Until(exp) > capability.TTL+time.Second {
			t.Fatalf("exp %v beyond the TTL", exp)
		}
		var reason string
		if err := e.db.Pool.QueryRow(ctx, `SELECT input_redacted->>'reason' FROM policy_decisions WHERE run_id=$1 AND 'capability_reissued' = ANY(reasons)`, e.run).Scan(&reason); err != nil || reason != "recovered" {
			t.Fatalf("audit reason %q %v", reason, err)
		}
		step("working")
		if rec := e.reissue("api"); rec.Code != 200 {
			t.Fatalf("working step: %d %s", rec.Code, rec.Body)
		}
		// a disabled user gets nothing, with or without a live step; the old token stays
		if _, err := e.db.Pool.Exec(ctx, `UPDATE principals SET disabled_at = now() WHERE id=$1`, e.user); err != nil {
			t.Fatal(err)
		}
		if rec := e.reissue("api"); rec.Code != 409 || errCode(rec) != "RUN_NOT_RUNNING" {
			t.Fatalf("disabled user: %d %s", rec.Code, rec.Body)
		}
		// an ended run is refused whatever its steps say
		if _, err := e.db.Pool.Exec(ctx, `UPDATE principals SET disabled_at = NULL WHERE id=$1`, e.user); err != nil {
			t.Fatal(err)
		}
		if rec := e.post("/v1/runs/"+e.run+"/end", "", nil); rec.Code != 200 {
			t.Fatal(rec.Body)
		}
		if rec := e.reissue("api"); rec.Code != 409 || errCode(rec) != "RUN_ENDED" {
			t.Fatalf("ended: %d %s", rec.Code, rec.Body)
		}
	})
	t.Run("an expired approval is refused", func(t *testing.T) {
		e := newRunsEnv(t)
		e.start(t)
		seedApproval(t, e.db, e.run, "mail.send_email")
		if _, err := e.db.Pool.Exec(ctx, `UPDATE approvals SET expires_at = now() - interval '1 second' WHERE tool_call_id = 'tc_'||$1`, e.run); err != nil {
			t.Fatal(err)
		}
		if rec := e.reissue("api"); rec.Code != 409 || errCode(rec) != "APPROVAL_EXPIRED" {
			t.Fatalf("%d %s", rec.Code, rec.Body)
		}
	})
	t.Run("an approval that was already used does not count", func(t *testing.T) {
		e := newRunsEnv(t)
		e.start(t)
		seedApproval(t, e.db, e.run, "mail.send_email")
		if _, err := e.db.Pool.Exec(ctx, `UPDATE approvals SET status='approved', decided_by='sec', decided_at=now(), consumed_at=now(), expires_at = now() + interval '5 minutes' WHERE tool_call_id = 'tc_'||$1`, e.run); err != nil {
			t.Fatal(err)
		}
		if _, err := e.db.Pool.Exec(ctx, `UPDATE runs SET status='running' WHERE id=$1`, e.run); err != nil {
			t.Fatal(err)
		}
		if rec := e.reissue("api"); rec.Code != 409 || errCode(rec) != "RUN_NOT_RUNNING" {
			t.Fatalf("%d %s", rec.Code, rec.Body)
		}
	})
}

// reissueExp reissues and returns the new token's expiry.
func (e *runsEnv) reissueExp(t *testing.T) time.Time {
	t.Helper()
	rec := e.reissue("api")
	if rec.Code != 200 {
		t.Fatalf("reissue: %d %s", rec.Code, rec.Body)
	}
	var out struct{ Capability string }
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	c, err := e.rt.Verify(context.Background(), out.Capability, e.run)
	if err != nil {
		t.Fatal(err)
	}
	return c.ExpiresAt.Time
}

type fakeSteps struct{}

func (fakeSteps) StepOutcome(_ context.Context, runID string, step int) (pipeline.StepResult, error) {
	if runID == "run_nope" {
		return pipeline.StepResult{}, pipeline.ErrStepRunNotFound
	}
	return pipeline.StepResult{Outcome: "done", Changes: step%2 == 0, OutputValueID: "v_1"}, nil
}

// The step outcome route is for the api service only and answers without content.
func TestStepOutcomeRoute(t *testing.T) {
	e := newRunsEnv(t)
	get := func(caller, run, step string) *httptest.ResponseRecorder {
		*e.caller = caller
		defer func() { *e.caller = "api" }()
		rec := httptest.NewRecorder()
		e.mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/runs/"+run+"/steps/"+step+"/outcome", nil))
		return rec
	}
	if rec := get("cli", e.run, "2"); rec.Code != 403 {
		t.Fatalf("cli: %d", rec.Code)
	}
	for _, step := range []string{"x", "-1", "1.5"} {
		if rec := get("api", e.run, step); rec.Code != 400 {
			t.Fatalf("step %q: %d", step, rec.Code)
		}
	}
	if rec := get("api", "run_nope", "1"); rec.Code != 404 || errCode(rec) != "RUN_NOT_FOUND" {
		t.Fatalf("unknown run: %d %s", rec.Code, rec.Body)
	}
	rec := get("api", e.run, "2")
	if rec.Code != 200 || strings.TrimSpace(rec.Body.String()) != `{"outcome":"done","changes":true,"output_value_id":"v_1","result_code":200}` {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
}
