// Package health provides liveness and readiness handlers.
package health

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"

	"github.com/senaa07/warden/firewall/internal/httpx"
)

const checkTimeout = time.Second

// pinger is the database seam: connectivity plus schema presence.
type pinger interface {
	Ping(ctx context.Context) error
	SchemaOK(ctx context.Context) error
}

type redisPinger interface {
	Ping(ctx context.Context) error
}

// Checker runs readiness checks against the firewall's dependencies.
type Checker struct {
	// DebugProbes is true while WARDEN_DEV_SANDBOX_PROBES=1 mounted the dev-only probe route; /readyz
	// always reports it so a forgotten flag is visible.
	DebugProbes bool
	DB          pinger
	Redis       redisPinger
	// Pins, if set, must report true once the registry pin cache has loaded.
	Pins interface{ Ready() bool }
	// Policy, if set, must report true once a policy bundle is loaded (no bundle = every call denied).
	Policy interface{ Ready() bool }
	// Sandbox, if set, reports the sandbox manager's runtime ("runsc", "runc") or an error when
	// the manager or its runtime is unavailable.
	Sandbox interface {
		Ready(ctx context.Context) (runtime string, runscAvailable bool, err error)
	}
}

// NewChecker adapts concrete clients to a Checker.
func NewChecker(db *pgxpool.Pool, rdb *redis.Client) Checker {
	return Checker{DB: pgDB{db}, Redis: redisClient{rdb}}
}

type pgDB struct{ pool *pgxpool.Pool }

func (p pgDB) Ping(ctx context.Context) error { return p.pool.Ping(ctx) }

func (p pgDB) SchemaOK(ctx context.Context) error {
	_, err := p.pool.Exec(ctx, "SELECT 1 FROM policy_decisions LIMIT 0")
	return err
}

type redisClient struct{ c *redis.Client }

func (r redisClient) Ping(ctx context.Context) error {
	if r.c == nil {
		return errors.New("redis client not configured")
	}
	return r.c.Ping(ctx).Err()
}

// Healthz reports liveness; it never touches dependencies.
func Healthz(w http.ResponseWriter, _ *http.Request) {
	httpx.WriteJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// Readyz reports readiness: database, schema, and Redis, each with a 1 s timeout.
func (c Checker) Readyz(w http.ResponseWriter, r *http.Request) {
	checks := []struct {
		code, msg string
		fn        func(context.Context) error
	}{
		{"DB_UNAVAILABLE", "database unreachable", c.DB.Ping},
		{"SCHEMA_MISSING", "database schema not migrated", c.DB.SchemaOK},
		{"REDIS_UNAVAILABLE", "redis unreachable", c.Redis.Ping},
	}
	for _, ck := range checks {
		ctx, cancel := context.WithTimeout(r.Context(), checkTimeout)
		err := ck.fn(ctx)
		cancel()
		if err != nil {
			httpx.WriteError(w, http.StatusServiceUnavailable, ck.code, ck.msg)
			return
		}
	}
	if c.Pins != nil && !c.Pins.Ready() {
		httpx.WriteError(w, http.StatusServiceUnavailable, "REGISTRY_NOT_LOADED", "tool pin cache not loaded")
		return
	}
	if c.Policy != nil && !c.Policy.Ready() {
		httpx.WriteError(w, http.StatusServiceUnavailable, "POLICY_NOT_LOADED", "no active policy bundle loaded")
		return
	}
	runtime := ""
	if c.Sandbox != nil {
		ctx, cancel := context.WithTimeout(r.Context(), checkTimeout)
		rt, _, err := c.Sandbox.Ready(ctx)
		cancel()
		if err != nil || rt == "" {
			httpx.WriteJSON(w, http.StatusServiceUnavailable, map[string]string{
				"code": "SANDBOX_UNAVAILABLE", "message": "sandbox runtime unavailable", "sandbox_runtime": "unavailable"})
			return
		}
		runtime = rt
	}
	body := map[string]any{"status": "ok", "debug_probes": c.DebugProbes}
	if runtime != "" {
		body["sandbox_runtime"] = runtime
	}
	httpx.WriteJSON(w, http.StatusOK, body)
}
