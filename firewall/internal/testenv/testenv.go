// Package testenv connects integration tests to the compose Postgres and Redis.
//
// Defaults match env.example with the host ports compose publishes on 127.0.0.1;
// override with WARDEN_TEST_DATABASE_URL / WARDEN_TEST_REDIS_URL (CI does). An
// unreachable service fails the test: integration tests never skip.
package testenv

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/senaa07/warden/firewall/internal/store"
)

const (
	defaultDatabaseURL = "postgres://warden:warden-dev-only@127.0.0.1:5432/warden?sslmode=disable" //nolint:gosec // G101: dev-only env.example default
	defaultRedisURL    = "redis://127.0.0.1:6379/0"
)

func getenv(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// DB opens the test database and closes it when the test ends.
func DB(t *testing.T) *store.DB {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	db, err := store.Open(ctx, getenv("WARDEN_TEST_DATABASE_URL", defaultDatabaseURL))
	if err != nil {
		t.Fatalf("test postgres unreachable (set WARDEN_TEST_DATABASE_URL): %v", err)
	}
	t.Cleanup(db.Close)
	return db
}

// Redis opens the test Redis and closes it when the test ends.
func Redis(t *testing.T) *redis.Client {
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
