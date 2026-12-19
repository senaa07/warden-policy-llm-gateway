//go:build integration

package policy

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/senaa07/warden/firewall/internal/objstore"
	"github.com/senaa07/warden/firewall/internal/store"
	"github.com/senaa07/warden/firewall/internal/testenv"
)

type fixture struct {
	act     *Activator
	db      *store.DB
	name    string
	agentID string
	rego    map[string][]byte
}

// newFixture creates a throwaway agent and bundle name so the seeded ops-assistant is untouched.
func newFixture(t *testing.T) *fixture {
	t.Helper()
	return newFixtureNamed(t, fmt.Sprintf("t2test-%d", time.Now().UnixNano()))
}

func newFixtureNamed(t *testing.T, name string) *fixture {
	t.Helper()
	db := testenv.DB(t)
	ctx := context.Background()
	agentID := "agent:" + name
	if _, err := db.Pool.Exec(ctx, `INSERT INTO principals (id, kind, name) VALUES ($1,'agent',$2)`, agentID, name); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Pool.Exec(ctx, `INSERT INTO agents (id, owner_id, purpose, policy_bundle_id, gateway_key_alias)
		VALUES ($1,'sec','t2 test','bundle:none','none')`, agentID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		c := context.Background()
		_, e1 := db.Pool.Exec(c, `DELETE FROM agents WHERE id=$1`, agentID)
		_, e2 := db.Pool.Exec(c, `DELETE FROM policy_bundles WHERE name=$1`, name)
		_, e3 := db.Pool.Exec(c, `DELETE FROM principals WHERE id=$1`, agentID)
		_, e4 := db.Pool.Exec(c, `DELETE FROM security_events WHERE kind='policy_activated' AND details->>'name'=$1`, name)
		for _, e := range []error{e1, e2, e3, e4} {
			if e != nil {
				t.Errorf("cleanup: %v", e)
			}
		}
	})
	_, r := loadRepoBundle(t)
	return &fixture{act: &Activator{DB: db, Objects: testenv.S3(t)}, db: db, name: name, agentID: agentID, rego: r}
}

func (f *fixture) compile(t *testing.T, version string, rego map[string][]byte) *Bundle {
	t.Helper()
	y, _ := loadRepoBundle(t)
	s := strings.Replace(string(y), "agent: ops-assistant", "agent: "+f.name, 1)
	s = strings.Replace(s, "version: "+repoVersion(y), "version: "+version, 1)
	b, err := Compile([]byte(s), rego)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func (f *fixture) statuses(t *testing.T) map[string]string {
	t.Helper()
	rows, err := f.db.Pool.Query(context.Background(), `SELECT version, status::text FROM policy_bundles WHERE name=$1`, f.name)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var v, s string
		if err := rows.Scan(&v, &s); err != nil {
			t.Fatal(err)
		}
		out[v] = s
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func (f *fixture) pointer(t *testing.T) string {
	t.Helper()
	var id string
	if err := f.db.Pool.QueryRow(context.Background(), `SELECT policy_bundle_id FROM agents WHERE id=$1`, f.agentID).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

func activateRetiresPreviousAndPointsAgent(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	b1 := f.compile(t, "1.0.0", f.rego)
	id1, err := f.act.Activate(ctx, b1, f.agentID, "sec")
	if err != nil {
		t.Fatal(err)
	}
	if f.pointer(t) != id1 || f.statuses(t)["1.0.0"] != "active" {
		t.Fatalf("after first: %v %s", f.statuses(t), f.pointer(t))
	}
	r2 := map[string][]byte{"toolcall.rego": append(append([]byte(nil), f.rego["toolcall.rego"]...), "\n# v2\n"...)}
	b2 := f.compile(t, "2.0.0", r2)
	id2, err := f.act.Activate(ctx, b2, f.agentID, "sec")
	if err != nil {
		t.Fatal(err)
	}
	st := f.statuses(t)
	if st["1.0.0"] != "retired" || st["2.0.0"] != "active" || f.pointer(t) != id2 {
		t.Fatalf("after second: %v %s", st, f.pointer(t))
	}
	// Re-activating the identical bundle is idempotent.
	if _, err := f.act.Activate(ctx, b2, f.agentID, "sec"); err != nil {
		t.Fatal(err)
	}
	// Same version, different content is refused.
	conflict := f.compile(t, "2.0.0", f.rego)
	if _, err := f.act.Activate(ctx, conflict, f.agentID, "sec"); err != ErrVersionConflict {
		t.Fatalf("want ErrVersionConflict, got %v", err)
	}
	if st := f.statuses(t); st["2.0.0"] != "active" || st["1.0.0"] != "retired" {
		t.Fatalf("conflict changed state: %v", st)
	}
	// Each activation wrote its event in its own transaction (from -> to, in order); the refused
	// conflict wrote none.
	rows, err := f.db.Pool.Query(ctx, `SELECT details->>'from', details->>'to', details->>'by' FROM security_events
		WHERE kind='policy_activated' AND details->>'name'=$1 ORDER BY id`, f.name)
	if err != nil {
		t.Fatal(err)
	}
	var trail []string
	for rows.Next() {
		var from, to, by string
		if err := rows.Scan(&from, &to, &by); err != nil {
			t.Fatal(err)
		}
		trail = append(trail, from+">"+to+" by "+by)
	}
	rows.Close()
	if strings.Join(trail, ",") != ">1.0.0 by sec,1.0.0>2.0.0 by sec,2.0.0>2.0.0 by sec" {
		t.Fatalf("activation events: %v", trail)
	}
	// A retired bundle still loads by its hash (pin-per-run), and an unknown hash does not.
	old, err := f.act.LoadBySHA(ctx, b1.SHA256)
	if err != nil || old.Hex() != b1.Hex() {
		t.Fatalf("LoadBySHA(retired): %v", err)
	}
	if _, err := f.act.LoadBySHA(ctx, make([]byte, 32)); err == nil {
		t.Fatal("unknown sha loaded")
	}
	// The stored bundle loads back with the same hash and decides identically.
	loaded, err := f.act.LoadActive(ctx, f.name)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Hex() != b2.Hex() {
		t.Fatalf("loaded %s want %s", loaded.Hex(), b2.Hex())
	}
	if _, err := NewEngine(loaded).Decide(ctx, spec11Input()); err != nil {
		t.Fatal(err)
	}
}

func badRegoLeavesPreviousActive(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	id1, err := f.act.Activate(ctx, f.compile(t, "1.0.0", f.rego), f.agentID, "sec")
	if err != nil {
		t.Fatal(err)
	}
	y, _ := loadRepoBundle(t)
	if _, err := Compile(y, map[string][]byte{"toolcall.rego": []byte("package warden.toolcall\nnot rego {")}); err == nil {
		t.Fatal("syntax error must fail compile, so activation never starts")
	}
	if f.pointer(t) != id1 || f.statuses(t)["1.0.0"] != "active" {
		t.Fatalf("previous bundle disturbed: %v %s", f.statuses(t), f.pointer(t))
	}
}

func activateUnknownAgentRollsBack(t *testing.T) {
	f := newFixture(t)
	if _, err := f.act.Activate(context.Background(), f.compile(t, "1.0.0", f.rego), "agent:nobody", "sec"); err == nil {
		t.Fatal("want error")
	}
	if len(f.statuses(t)) != 0 {
		t.Fatalf("bundle row leaked: %v", f.statuses(t))
	}
}

func activateObjectStoreDownLeavesStateUntouched(t *testing.T) {
	f := newFixture(t)
	dead, err := objstore.NewS3("http://127.0.0.1:1", "a", "b", "warden-policies")
	if err != nil {
		t.Fatal(err)
	}
	f.act.Objects = dead
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := f.act.Activate(ctx, f.compile(t, "1.0.0", f.rego), f.agentID, "sec"); err == nil {
		t.Fatal("want error")
	}
	if len(f.statuses(t)) != 0 || f.pointer(t) != "bundle:none" {
		t.Fatalf("state changed: %v %s", f.statuses(t), f.pointer(t))
	}
}

// I5: concurrent activations of different versions serialize; exactly one bundle stays active,
// and the database refuses a second active row outright.
func TestConcurrentActivationLeavesOneActive(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	const n = 6
	errs := make(chan error, n)
	for i := range n {
		r := map[string][]byte{"toolcall.rego": append(append([]byte(nil), f.rego["toolcall.rego"]...), fmt.Sprintf("\n# v%d\n", i)...)}
		b := f.compile(t, fmt.Sprintf("3.0.%d", i), r)
		go func() {
			_, err := f.act.Activate(ctx, b, f.agentID, "sec")
			errs <- err
		}()
	}
	for range n {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	active := 0
	for _, s := range f.statuses(t) {
		if s == "active" {
			active++
		}
	}
	if active != 1 {
		t.Fatalf("want exactly one active bundle, got %d: %v", active, f.statuses(t))
	}
	if _, err := f.act.LoadActive(ctx, f.name); err != nil {
		t.Fatal(err)
	}
	_, err := f.db.Pool.Exec(ctx, `INSERT INTO policy_bundles (id, name, version, status, rego_uri, data_json, sha256, created_by)
		VALUES ($1,$2,'9.9.9','active','x','{}','\x00','sec')`, "bundle:"+f.name+":9.9.9", f.name)
	if err == nil {
		t.Fatal("second active row accepted: policy_bundles_one_active missing")
	}
}

func loadActiveErrorsWithoutExactlyOne(t *testing.T) {
	f := newFixture(t)
	if _, err := f.act.LoadActive(context.Background(), f.name); err == nil {
		t.Fatal("no active bundle must be an error")
	}
}

func activateUnknownAgentIsTyped(t *testing.T) {
	f := newFixture(t)
	if _, err := f.act.Activate(context.Background(), f.compile(t, "1.0.0", f.rego), "agent:nobody", "sec"); !errors.Is(err, ErrUnknownAgent) {
		t.Fatalf("got %v", err)
	}
}

func activateUnknownResourceGroupIsRefused(t *testing.T) {
	f := newFixture(t)
	y, _ := loadRepoBundle(t)
	s := strings.Replace(string(y), "agent: ops-assistant", "agent: "+f.name, 1)
	s = strings.Replace(s, "general: [group:all-staff]", "general: [group:no-such-group]", 1)
	b, err := Compile([]byte(s), f.rego)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.act.Activate(context.Background(), b, f.agentID, "sec"); !errors.Is(err, ErrUnknownGroup) {
		t.Fatalf("got %v", err)
	}
	if got := f.statuses(t); len(got) != 0 {
		t.Fatalf("nothing may be stored: %v", got)
	}
}

func activateObjectStoreErrorIsTyped(t *testing.T) {
	f := newFixture(t)
	dead, err := objstore.NewS3("http://127.0.0.1:1", "a", "b", "warden-policies")
	if err != nil {
		t.Fatal(err)
	}
	f.act.Objects = dead
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := f.act.Activate(ctx, f.compile(t, "1.0.0", f.rego), f.agentID, "sec"); !errors.Is(err, ErrObjectStore) {
		t.Fatalf("got %v", err)
	}
}

// labelsOff compiles the repo bundle for the fixture with the eval-only labels switch off.
func (f *fixture) labelsOff(t *testing.T, version string) *Bundle {
	t.Helper()
	y, _ := loadRepoBundle(t)
	s := strings.Replace(string(y), "agent: ops-assistant", "agent: "+f.name, 1)
	s = strings.Replace(s, "version: "+repoVersion(y), "version: "+version, 1)
	s += "labels:\n  enabled: false\n"
	b, err := Compile([]byte(s), f.rego)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func (f *fixture) labelsOffEvents(t *testing.T) int {
	t.Helper()
	var n int
	err := f.db.Pool.QueryRow(context.Background(),
		`SELECT count(*) FROM security_events WHERE kind='labels_off_activation' AND details->>'agent'=$1`, f.agentID).Scan(&n)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func labelsOffRefusedForNonEvalAgent(t *testing.T) {
	f := newFixture(t) // agent:t2test-N is not an evaluation agent
	b := f.labelsOff(t, "1.0.0")
	if _, err := f.act.Activate(context.Background(), b, f.agentID, "sec"); !errors.Is(err, ErrLabelsOffForbidden) {
		t.Fatalf("want ErrLabelsOffForbidden, got %v", err)
	}
	if len(f.statuses(t)) != 0 || f.pointer(t) != "bundle:none" || f.labelsOffEvents(t) != 0 {
		t.Fatalf("a refused activation changed state: %v %s", f.statuses(t), f.pointer(t))
	}
	// The same bundle with labels on activates fine.
	if _, err := f.act.Activate(context.Background(), f.compile(t, "1.0.1", f.rego), f.agentID, "sec"); err != nil {
		t.Fatal(err)
	}
}

func labelsOffAllowedForEvalAgentAndAudited(t *testing.T) {
	f := newFixtureNamed(t, fmt.Sprintf("agentdojo-t2test-%d", time.Now().UnixNano()))
	t.Cleanup(func() {
		if _, err := f.db.Pool.Exec(context.Background(), `DELETE FROM security_events WHERE kind='labels_off_activation' AND details->>'agent'=$1`, f.agentID); err != nil {
			t.Errorf("cleanup: %v", err)
		}
	})
	ctx := context.Background()
	b := f.labelsOff(t, "1.0.0")
	id, err := f.act.Activate(ctx, b, f.agentID, "sec")
	if err != nil {
		t.Fatal(err)
	}
	if f.pointer(t) != id || f.labelsOffEvents(t) != 1 {
		t.Fatalf("pointer %s events %d", f.pointer(t), f.labelsOffEvents(t))
	}
	loaded, err := f.act.LoadActive(ctx, f.name)
	if err != nil || loaded.LabelsEnabled() {
		t.Fatalf("labels must load back off: %v", err)
	}
	// Every activation with labels off writes an event, a re-activation included.
	if _, err := f.act.Activate(ctx, b, f.agentID, "sec"); err != nil {
		t.Fatal(err)
	}
	if n := f.labelsOffEvents(t); n != 2 {
		t.Fatalf("events after re-activation: %d", n)
	}
	// A labels-on activation writes none.
	if _, err := f.act.Activate(ctx, f.compile(t, "2.0.0", f.rego), f.agentID, "sec"); err != nil {
		t.Fatal(err)
	}
	if n := f.labelsOffEvents(t); n != 2 {
		t.Fatalf("events after labels-on activation: %d", n)
	}
}

// Activation: the happy path (retire the previous, idempotent, version conflict, audit trail,
// pin-per-run loads), then every failure leaves the state untouched.
func TestActivate(t *testing.T) {
	t.Run("no active bundle is an error", loadActiveErrorsWithoutExactlyOne)
	t.Run("retires previous and points agent", activateRetiresPreviousAndPointsAgent)
}

func TestActivateFailuresLeaveStateUntouched(t *testing.T) {
	t.Run("bad rego", badRegoLeavesPreviousActive)
	t.Run("unknown agent rolls back", activateUnknownAgentRollsBack)
	t.Run("unknown agent is typed", activateUnknownAgentIsTyped)
	t.Run("unknown resource group is refused", activateUnknownResourceGroupIsRefused)
	t.Run("object store down", activateObjectStoreDownLeavesStateUntouched)
	t.Run("object store error is typed", activateObjectStoreErrorIsTyped)
}

// The eval-only labels switch: refused for ordinary agents, audited for evaluation agents.
func TestLabelsOffActivation(t *testing.T) {
	t.Run("refused for non-eval agent", labelsOffRefusedForNonEvalAgent)
	t.Run("allowed for eval agent and audited", labelsOffAllowedForEvalAgentAndAudited)
}
