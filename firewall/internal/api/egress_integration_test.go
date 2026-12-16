//go:build integration

package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/senaa07/warden/firewall/internal/auth"
	"github.com/senaa07/warden/firewall/internal/testenv"
)

func TestEgressBlockHaltsRun(t *testing.T) {
	db := testenv.DB(t)
	ctx := context.Background()
	run := testenv.Run(t, db)
	sandbox := "sbx-egress-" + run
	secret := "0123456789abcdef"
	sum := sha256.Sum256([]byte(secret))
	var list []string
	var raw []byte
	if err := db.Pool.QueryRow(ctx, `SELECT egress_allowlist FROM tool_servers WHERE name = 'mail'`).Scan(&raw); err != nil {
		t.Fatalf("mail tool server must exist (make tools-sync): %v", err)
	}
	if err := json.Unmarshal(raw, &list); err != nil || len(list) == 0 {
		t.Fatalf("mail allowlist %q: %v", raw, err)
	}
	if _, err := db.Pool.Exec(ctx, `
		INSERT INTO sandbox_executions (id, profile_id, container_id, image_digest, started_at, run_id, server, network, proxy_secret_hash)
		VALUES ($1, 'tool-egress', 'c', 'sha256:x', now(), $2, 'mail', 'n', $3)`, sandbox, run, sum[:]); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for q, arg := range map[string]string{
			`DELETE FROM egress_events WHERE sandbox_execution_id = $1`: sandbox,
			`DELETE FROM security_events WHERE run_id = $1`:             run,
		} {
			if _, err := db.Pool.Exec(ctx, q, arg); err != nil {
				t.Errorf("cleanup: %v", err)
			}
		}
		if _, err := db.Pool.Exec(ctx, `DELETE FROM sandbox_executions WHERE id = $1`, sandbox); err != nil {
			t.Errorf("cleanup: %v", err)
		}
	})

	var halted []string
	e := &Egress{DB: db, Halt: func(_ context.Context, r string) { halted = append(halted, r) }}
	mux := http.NewServeMux()
	caller := "egress"
	e.Register(mux, func(h http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			h.ServeHTTP(w, r.WithContext(auth.WithCaller(r.Context(), caller)))
		})
	})
	post := func(path string, body any) *httptest.ResponseRecorder {
		b, _ := json.Marshal(body)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest("POST", path, bytes.NewReader(b)))
		return rec
	}

	// authorize: good secret + allowlisted host, wrong secret, non-allowlisted host.
	var res struct {
		Allowed   bool
		Allowlist []string
	}
	rec := post("/v1/egress/authorize", map[string]any{"sandbox_id": sandbox, "secret": secret, "host": "mail.acme.test", "port": 8100})
	if err := json.Unmarshal(rec.Body.Bytes(), &res); rec.Code != 200 || err != nil || !res.Allowed || !slices.Equal(res.Allowlist, list) {
		t.Fatalf("allowed: %d %s", rec.Code, rec.Body)
	}
	rec = post("/v1/egress/authorize", map[string]any{"sandbox_id": sandbox, "secret": secret, "host": "evil.io", "port": 80})
	res.Allowed = true
	if err := json.Unmarshal(rec.Body.Bytes(), &res); rec.Code != 200 || err != nil || res.Allowed {
		t.Fatalf("non-allowlisted: %d %s", rec.Code, rec.Body)
	}
	if rec = post("/v1/egress/authorize", map[string]any{"sandbox_id": sandbox, "secret": "nope", "host": "mail.acme.test", "port": 8100}); rec.Code != 401 {
		t.Fatalf("bad secret: %d", rec.Code)
	}
	caller = "api"
	if rec = post("/v1/egress/authorize", map[string]any{"sandbox_id": sandbox, "secret": secret, "host": "mail.acme.test", "port": 8100}); rec.Code != 403 {
		t.Fatalf("wrong caller: %d", rec.Code)
	}
	caller = "egress"

	// An allowed event is recorded and does not halt.
	if rec = post("/v1/egress/events", map[string]any{"sandbox_id": sandbox, "host": "mail.acme.test", "port": 8100, "allowed": true, "bytes_out": 12, "reason": "allowed"}); rec.Code != 204 {
		t.Fatalf("allowed event: %d %s", rec.Code, rec.Body)
	}
	var status string
	_ = db.Pool.QueryRow(ctx, `SELECT status FROM runs WHERE id = $1`, run).Scan(&status)
	if status != "running" || len(halted) != 0 {
		t.Fatalf("allowed event halted the run: %s %v", status, halted)
	}

	// A blocked event halts the run and writes the security event.
	if rec = post("/v1/egress/events", map[string]any{"sandbox_id": sandbox, "host": "evil.io", "port": 80, "allowed": false, "reason": "not_allowlisted"}); rec.Code != 204 {
		t.Fatalf("blocked event: %d %s", rec.Code, rec.Body)
	}
	_ = db.Pool.QueryRow(ctx, `SELECT status FROM runs WHERE id = $1`, run).Scan(&status)
	if status != "halted" || !slices.Equal(halted, []string{run}) {
		t.Fatalf("run not halted: %s %v", status, halted)
	}
	var n int
	_ = db.Pool.QueryRow(ctx, `SELECT count(*) FROM security_events WHERE run_id = $1 AND kind = 'egress_blocked'`, run).Scan(&n)
	if n != 1 {
		t.Fatalf("EGRESS_BLOCKED rows: %d", n)
	}
	_ = db.Pool.QueryRow(ctx, `SELECT count(*) FROM egress_events WHERE sandbox_execution_id = $1`, sandbox).Scan(&n)
	if n != 2 {
		t.Fatalf("egress_events rows: %d", n)
	}
	_ = db.Pool.QueryRow(ctx, `SELECT count(*) FROM egress_events WHERE sandbox_execution_id = $1 AND NOT allowed AND dest_host = 'evil.io'`, sandbox).Scan(&n)
	if n != 1 {
		t.Fatalf("blocked egress_events rows: %d", n)
	}
}
