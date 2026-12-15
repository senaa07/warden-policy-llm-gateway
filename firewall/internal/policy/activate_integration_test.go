//go:build integration

package policy

import (
	"context"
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
	db := testenv.DB(t)
	ctx := context.Background()
	name := fmt.Sprintf("t2test-%d", time.Now().UnixNano())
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
		for _, e := range []error{e1, e2, e3} {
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
	s = strings.Replace(s, "version: 1.3.0", "version: "+version, 1)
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

func TestActivateRetiresPreviousAndPointsAgent(t *testing.T) {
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

func TestBadRegoLeavesPreviousActive(t *testing.T) {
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

func TestActivateUnknownAgentRollsBack(t *testing.T) {
	f := newFixture(t)
	if _, err := f.act.Activate(context.Background(), f.compile(t, "1.0.0", f.rego), "agent:nobody", "sec"); err == nil {
		t.Fatal("want error")
	}
	if len(f.statuses(t)) != 0 {
		t.Fatalf("bundle row leaked: %v", f.statuses(t))
	}
}

func TestActivateObjectStoreDownLeavesStateUntouched(t *testing.T) {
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
