//go:build integration

package sandbox

import (
	"context"
	"testing"

	"github.com/senaa07/warden/firewall/internal/testenv"
)

func TestReaperIdleAndOrphans(t *testing.T) {
	db := testenv.DB(t)
	ctx := context.Background()
	d := newFakeDocker()
	m := &Manager{Docker: d, Store: PG{DB: db}}
	run := "reap-" + t.Name()
	t.Cleanup(func() { _, _ = db.Pool.Exec(ctx, `DELETE FROM sandbox_executions WHERE run_id = $1`, run) })

	// Two sandboxes with live containers: one idle 16 min, one fresh.
	mk := func(id, server string) {
		cid, _ := d.CreateContainer(ctx, ContainerSpec{Name: id, Labels: map[string]string{labelManaged: "1", labelRun: run, labelSandbox: id}, Network: NetworkName(run, server)})
		_ = d.CreateNetwork(ctx, NetworkName(run, server), map[string]string{labelManaged: "1", labelRun: run})
		if err := (PG{DB: db}).Insert(ctx, Row{ID: id, ProfileID: "tool-readonly", ContainerID: cid, ImageDigest: "sha256:x", RunID: run, Server: server, Network: NetworkName(run, server)}); err != nil {
			t.Fatal(err)
		}
	}
	mk("sbx-idle-"+run, "weather")
	mk("sbx-fresh-"+run, "docs")
	if _, err := db.Pool.Exec(ctx, `UPDATE sandbox_executions SET last_used_at = now() - interval '16 minutes' WHERE id = $1`, "sbx-idle-"+run); err != nil {
		t.Fatal(err)
	}
	// An orphan: labelled container and network with no row.
	_, _ = d.CreateContainer(ctx, ContainerSpec{Name: "orphan", Labels: map[string]string{labelManaged: "1", labelRun: "ghost"}})
	_ = d.CreateNetwork(ctx, "wdn-orphan", map[string]string{labelManaged: "1", labelRun: "ghost"})
	// A row whose container is gone.
	if err := (PG{DB: db}).Insert(ctx, Row{ID: "sbx-gone-" + run, ProfileID: "tool-readonly", ContainerID: "missing", ImageDigest: "sha256:x", RunID: run, Server: "mail", Network: "wdn-gone"}); err != nil {
		t.Fatal(err)
	}

	if err := m.ReapOrphans(ctx); err != nil {
		t.Fatal(err)
	}
	if _, ok := d.networks["wdn-orphan"]; ok {
		t.Error("orphan network survived")
	}
	for _, id := range d.sandboxes() {
		if d.containers[id].Name == "orphan" {
			t.Error("orphan container survived")
		}
	}
	var reason *string
	if err := db.Pool.QueryRow(ctx, `SELECT killed_reason FROM sandbox_executions WHERE id = $1 AND ended_at IS NOT NULL`, "sbx-gone-"+run).Scan(&reason); err != nil || reason == nil || *reason != "policy" {
		t.Errorf("gone row: reason=%v err=%v", reason, err)
	}

	if err := m.Reap(ctx); err != nil {
		t.Fatal(err)
	}
	var open int
	if err := db.Pool.QueryRow(ctx, `SELECT count(*) FROM sandbox_executions WHERE run_id = $1 AND ended_at IS NULL`, run).Scan(&open); err != nil || open != 1 {
		t.Fatalf("open rows = %d, want 1 (the fresh one): %v", open, err)
	}
	if got := len(d.sandboxes()); got != 1 {
		t.Fatalf("containers left = %d, want 1", got)
	}
}
