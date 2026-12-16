//go:build integration

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"

	"github.com/senaa07/warden/firewall/internal/auth"
	"github.com/senaa07/warden/firewall/internal/capability"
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
	a := &RunsAPI{Admin: &ToolsAdmin{Reg: registry.New(db, rdb, nil, nil, nil), DB: db}, Runs: rt}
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

func TestRunStartRejections(t *testing.T) {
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
}

func TestRunStartEndAndKillSwitch(t *testing.T) {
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
}

func TestRunEnd(t *testing.T) {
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
}

func TestStartAfterEndIsRefused(t *testing.T) {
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
}

func TestRunStartBundleChanged(t *testing.T) {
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
			_, revokeErr = e.rt.RevokeAgent(ctx, e.agent, "sec")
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
