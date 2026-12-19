// Command sandboxmgr is the Warden sandbox manager: the only service with the Docker socket.
package main

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/senaa07/warden/firewall/internal/auth"
	"github.com/senaa07/warden/firewall/internal/health"
	"github.com/senaa07/warden/firewall/internal/sandbox"
	"github.com/senaa07/warden/firewall/internal/store"
)

const (
	audience        = "sandboxmgr"
	defaultListen   = ":8300"
	defaultDocker   = "unix:///var/run/docker.sock"
	shutdownTimeout = 10 * time.Second
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "-healthcheck" {
		os.Exit(probe())
	}
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	if err := run(log); err != nil {
		log.Error("sandboxmgr exited", "err", err)
		os.Exit(1)
	}
}

func env(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// probe is the container healthcheck (distroless has no curl): it hits /healthz on loopback.
func probe() int {
	_, port, err := net.SplitHostPort(env("SANDBOXMGR_LISTEN_ADDR", defaultListen))
	if err != nil {
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://127.0.0.1:"+port+"/healthz", nil) //nolint:gosec // G704: loopback-only probe
	if err != nil {
		return 1
	}
	resp, err := http.DefaultClient.Do(req) //nolint:gosec // G704: same loopback-only probe
	if err != nil {
		return 1
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 1
	}
	return 0
}

func run(log *slog.Logger) error {
	secret := os.Getenv("WARDEN_SERVICE_SECRET")
	if secret == "" {
		return errors.New("WARDEN_SERVICE_SECRET is required")
	}
	dbURL := os.Getenv("WARDEN_SANDBOXMGR_DATABASE_URL")
	if dbURL == "" {
		return errors.New("WARDEN_SANDBOXMGR_DATABASE_URL is required")
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()

	dk, err := sandbox.NewSDK(env("DOCKER_HOST", defaultDocker))
	if err != nil {
		return err
	}
	pool, err := openPool(ctx, dbURL)
	if err != nil {
		return err
	}
	defer pool.Close()

	m := &sandbox.Manager{
		Docker: dk, Store: sandbox.PG{DB: pool}, Log: log,
		AllowRunc: os.Getenv("WARDEN_DEV_ALLOW_RUNC") == "1",
	}
	if m.AllowRunc {
		log.Warn("WARDEN_DEV_ALLOW_RUNC=1: runc allowed (development only)")
	}
	if v := os.Getenv("WARDEN_SANDBOX_IDLE"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d <= 0 {
			return errors.New("WARDEN_SANDBOX_IDLE must be a positive duration such as 15m")
		}
		m.IdleAfter = d
	}
	debug := os.Getenv("WARDEN_DEV_SANDBOX_PROBES") == "1"
	if debug {
		log.Warn("WARDEN_DEV_SANDBOX_PROBES=1: POST /v1/debug/exec is enabled (development only)")
	}
	rt, runsc, rerr := m.Ready(ctx)
	if rerr != nil {
		log.Warn("sandbox runtime not ready", "runtime", rt, "runsc_available", runsc, "err", rerr)
	} else {
		log.Info("sandbox runtime", "runtime", rt, "runsc_available", runsc)
	}
	// Orphans from a previous process are reaped before serving. Docker or Postgres may start
	// late, so this retries until it works or the process is told to stop.
	if err := reapAtStart(ctx, log, m); err != nil {
		return err
	}
	go m.RunReaper(ctx)

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", health.Healthz)
	(&sandbox.API{M: m, DebugExec: debug}).Register(mux, auth.Verifier{Secrets: map[string][]byte{"firewall": []byte(secret)}, Audience: audience}.Middleware)
	srv := &http.Server{Addr: env("SANDBOXMGR_LISTEN_ADDR", defaultListen), Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() {
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()
	log.Info("listening", "addr", srv.Addr)
	if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func openPool(ctx context.Context, url string) (*store.DB, error) {
	// pgxpool connects lazily; Open pings, so wait for Postgres with a bounded retry.
	var last error
	for range 30 {
		db, err := store.Open(ctx, url)
		if err == nil {
			return db, nil
		}
		last = err
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
	return nil, last
}

func reapAtStart(ctx context.Context, log *slog.Logger, m *sandbox.Manager) error {
	delay := time.Second
	for {
		err := m.ReapOrphans(ctx)
		if err == nil {
			return nil
		}
		log.Warn("orphan reap failed; retrying", "err", err, "retry_in", delay)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(delay):
		}
		delay = min(delay*2, 15*time.Second)
	}
}
