// Package testenv connects integration tests to the compose Postgres and Redis.
//
// Defaults match env.example with the host ports compose publishes on 127.0.0.1, and the migration-built
// warden_test database (`make test-db`), never the dev database;
// override with WARDEN_TEST_DATABASE_URL / WARDEN_TEST_REDIS_URL (CI does). An
// unreachable service fails the test: integration tests never skip.
package testenv

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/redis/go-redis/v9"

	"github.com/senaa07/warden/firewall/internal/objstore"
	"github.com/senaa07/warden/firewall/internal/store"
)

const (
	defaultDatabaseURL = "postgres://warden:warden-dev-only@127.0.0.1:5432/warden_test?sslmode=disable" //nolint:gosec // G101: dev-only env.example default
	defaultRedisURL    = "redis://127.0.0.1:6379/0"
)

func getenv(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// DB opens the test database and closes it when the test ends.
func DB(t testing.TB) *store.DB {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	db, err := store.Open(ctx, getenv("WARDEN_TEST_DATABASE_URL", defaultDatabaseURL))
	if err != nil {
		t.Fatalf("test postgres unreachable (set WARDEN_TEST_DATABASE_URL): %v", err)
	}
	t.Cleanup(db.Close)
	// A test database that predates migration 20261222000007 gets its column here (idempotent).
	if _, err := db.Pool.Exec(ctx, `ALTER TABLE tool_calls ADD COLUMN IF NOT EXISTS started_at TIMESTAMPTZ`); err != nil {
		t.Fatalf("test database: %v", err)
	}
	return db
}

// Redis opens the test Redis and closes it when the test ends.
func Redis(t testing.TB) *redis.Client {
	t.Helper()
	opts, err := redis.ParseURL(getenv("WARDEN_TEST_REDIS_URL", defaultRedisURL))
	if err != nil {
		t.Fatalf("WARDEN_TEST_REDIS_URL: %v", err)
	}
	rdb := redis.NewClient(opts)
	t.Cleanup(func() { _ = rdb.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := rdb.Ping(ctx).Err(); err != nil {
		t.Fatalf("test redis unreachable (set WARDEN_TEST_REDIS_URL): %v", err)
	}
	return rdb
}

// S3 opens the compose object store (SeaweedFS S3) on the warden-policies bucket.
// Override with WARDEN_TEST_S3_ENDPOINT / WARDEN_TEST_S3_ACCESS_KEY / WARDEN_TEST_S3_SECRET_KEY.
func S3(t testing.TB) *objstore.S3 {
	t.Helper()
	return S3Bucket(t, "warden-policies")
}

// S3Bucket is S3 on an arbitrary bucket (created if missing).
func S3Bucket(t testing.TB, bucket string) *objstore.S3 {
	t.Helper()
	s, err := objstore.NewS3(
		getenv("WARDEN_TEST_S3_ENDPOINT", "http://127.0.0.1:8333"),
		getenv("WARDEN_TEST_S3_ACCESS_KEY", "warden-dev-access"),
		getenv("WARDEN_TEST_S3_SECRET_KEY", "warden-dev-secret-key"), //nolint:gosec // G101: dev-only env.example default
		bucket)
	if err != nil {
		t.Fatalf("test s3 config: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := s.EnsureBucket(ctx); err != nil {
		t.Fatalf("test s3 unreachable (set WARDEN_TEST_S3_ENDPOINT): %v", err)
	}
	return s
}

// Run seeds a user principal, an agent and a run, deletes them (and any values of the run) when the
// test ends, and returns the run id. Values reference runs, so tests that store values need this.
func Run(t testing.TB, db *store.DB) string {
	t.Helper()
	ctx := context.Background()
	var suffix [6]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		t.Fatal(err)
	}
	n := hex.EncodeToString(suffix[:])
	user, agent, run := "user:t-"+n, "agent:t-"+n, "run_t"+n
	for _, q := range []string{
		`INSERT INTO principals (id, kind, name) VALUES ('` + user + `','user','t')`,
		`INSERT INTO principals (id, kind, name) VALUES ('` + agent + `','agent','t')`,
		`INSERT INTO agents (id, owner_id, purpose, policy_bundle_id, gateway_key_alias) VALUES ('` + agent + `','sec','t','bundle:none','none')`,
		`INSERT INTO runs (id, agent_id, user_id, policy_bundle_sha) VALUES ('` + run + `','` + agent + `','` + user + `','\x00')`,
	} {
		if _, err := db.Pool.Exec(ctx, q); err != nil {
			t.Fatalf("seed run: %v", err)
		}
	}
	t.Cleanup(func() {
		for _, q := range []string{
			`UPDATE runs SET query_value_id = NULL WHERE id = '` + run + `'`,
			`DELETE FROM value_lineage WHERE child_id IN (SELECT id FROM "values" WHERE run_id = '` + run + `')`,
			`DELETE FROM "values" WHERE run_id = '` + run + `'`,
			`DELETE FROM runs WHERE id = '` + run + `'`,
			`DELETE FROM agents WHERE id = '` + agent + `'`,
			`DELETE FROM principals WHERE id IN ('` + user + `','` + agent + `')`,
		} {
			if _, err := db.Pool.Exec(ctx, q); err != nil {
				t.Errorf("cleanup: %v", err)
			}
		}
	})
	return run
}

// PurgeRunAudit registers a cleanup that deletes the audit rows of run (decisions, tool calls,
// security events, capability tokens). policy_decisions is append-only, so the delete happens in
// one transaction that disables the trigger (transactional DDL: no other session ever sees it
// disabled). Call it after Run so it executes before Run's own cleanup.
func PurgeRunAudit(t testing.TB, db *store.DB, run string) {
	t.Helper()
	t.Cleanup(func() {
		ctx := context.Background()
		err := db.Tx(ctx, func(tx pgx.Tx) error {
			for _, q := range []string{
				`ALTER TABLE policy_decisions DISABLE TRIGGER policy_decisions_append_only`,
				`UPDATE tool_calls SET approval_id = NULL WHERE run_id = '` + run + `'`,
				`DELETE FROM approvals WHERE tool_call_id IN (SELECT id FROM tool_calls WHERE run_id = '` + run + `')`,
				`DELETE FROM policy_decisions WHERE run_id = '` + run + `'`,
				`ALTER TABLE policy_decisions ENABLE TRIGGER policy_decisions_append_only`,
				`DELETE FROM tool_calls WHERE run_id = '` + run + `'`,
				`DELETE FROM security_events WHERE run_id = '` + run + `'`,
				`DELETE FROM capability_tokens WHERE run_id = '` + run + `'`,
			} {
				if _, err := tx.Exec(ctx, q); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			t.Errorf("purge audit rows of %s: %v", run, err)
		}
	})
}

// DBNoCleanup opens a second pool that the test closes itself (to simulate Postgres going away).
func DBNoCleanup(t testing.TB) *store.DB {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	db, err := store.Open(ctx, getenv("WARDEN_TEST_DATABASE_URL", defaultDatabaseURL))
	if err != nil {
		t.Fatalf("test postgres unreachable (set WARDEN_TEST_DATABASE_URL): %v", err)
	}
	return db
}

// PurgeAnchor registers a cleanup that deletes the audit_anchors row of day (YYYY-MM-DD). The table
// is append-only, so the delete runs in one transaction that disables the triggers (transactional
// DDL: no other session sees them disabled).
func PurgeAnchor(t testing.TB, db *store.DB, day string) {
	t.Helper()
	t.Cleanup(func() {
		ctx := context.Background()
		err := db.Tx(ctx, func(tx pgx.Tx) error {
			for _, q := range []string{
				`ALTER TABLE audit_anchors DISABLE TRIGGER audit_anchors_append_only`,
				`DELETE FROM audit_anchors WHERE day = '` + day + `'`,
				`ALTER TABLE audit_anchors ENABLE TRIGGER audit_anchors_append_only`,
			} {
				if _, err := tx.Exec(ctx, q); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			t.Errorf("purge anchor %s: %v", day, err)
		}
	})
}
